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
				if err != nil || f <= 0 {
					return 0, false
				}
				return f * suf.mult, true
			}
		}
		return 0, false
	}
	v := strings.TrimSpace(strings.TrimSuffix(raw, "ms"))
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f <= 0 {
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
	case "--throttle", "--sleep":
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
	case "--delay", "-delay", "--throttle", "--sleep", "-Pause":
		return true
	}
	return false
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
		switch name {
		case "--threads", "-threads", "--worker", "--workers",
			"--concurrency", "-concurrency", "--max-threads":
			if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n > 0 {
				// NEXT16B: duplicate long flag ka max
				// (--threads 50 --threads 1 pehle par=1
				// deta tha); short flag product pehle
				// se conservative hai.
				if !seen || n > par {
					par = n
				}
				seen = true
			}
		case "-t", "-c", "-W", "-x", "-j":
			n, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil {
				continue // non-numeric value: not a count
			}
			if !laneLParFlags[tool][name] {
				if name == "-t" || name == "-c" {
					return 0, false
				}
				continue
			}
			if n > 0 {
				if seen {
					par *= n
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
			continue
		}
		if !hasVal {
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
		if !isPacingFlag(tool, name) {
			continue
		}
		if !hasVal && i+1 < len(out) {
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
		if hasVal {
			out[i] = name + "=" + rendered
		} else if i+1 < len(out) {
			out[i+1] = rendered
		}
	}
	return out
}
