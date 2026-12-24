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
var delaySecondsTools = map[string]bool{
	"sqlmap": true, "ghauri": true, "xsser": true,
}

// pacingDelayMs returns the per-request delay one pacing flag
// imposes, in milliseconds. ok=false: flag pacing nahi hai ya
// value parse nahi hoti / zero hai (zero delay = koi cap nahi).
func pacingDelayMs(tool, name, val string) (float64, bool) {
	v := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(val), "ms"))
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f <= 0 {
		return 0, false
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

func isPacingFlag(name string) bool {
	switch name {
	case "--delay", "-delay", "--throttle", "--sleep", "-Pause":
		return true
	}
	return false
}

// argvParallelism reads the concurrency multiplier pacing
// derivation needs. Long flags are unambiguous; -t is threads
// only for gobuster (pipeline template proven). Any other
// numeric -t/-c is ambiguous: ok=false, derivation refused.
func argvParallelism(tool string, argv []string) (int, bool) {
	par := 1
	for i, a := range argv {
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
				par = n
			}
		case "-t":
			if tool != "gobuster" {
				if _, err := strconv.Atoi(strings.TrimSpace(val)); err == nil {
					return 0, false
				}
				continue
			}
			if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n > 0 {
				par = n
			}
		case "-c":
			if _, err := strconv.Atoi(strings.TrimSpace(val)); err == nil {
				return 0, false
			}
		}
	}
	return par, true
}

// pacingRateFromArgv derives req/sec from pacing flags:
// rate = ceil(parallelism * 1000 / delayMs), clamped 1..5 by
// the caller. The slowest (largest) delay wins when several
// pacing flags ride together.
func pacingRateFromArgv(tool string, argv []string) (int, bool) {
	delayMs := 0.0
	for i, a := range argv {
		name, val, hasVal := a, "", false
		if eq := strings.Index(a, "="); eq > 0 && strings.HasPrefix(a, "-") {
			name, val, hasVal = a[:eq], a[eq+1:], true
		}
		if !isPacingFlag(name) {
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
		if ms > delayMs {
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
	par, ok := argvParallelism(tool, argv)
	if !ok || grant < 1 {
		return argv
	}
	wantMs := float64(par) * 1000 / float64(grant)
	out := append([]string{}, argv...)
	for i, a := range out {
		name, val, hasVal := a, "", false
		if eq := strings.Index(a, "="); eq > 0 && strings.HasPrefix(a, "-") {
			name, val, hasVal = a[:eq], a[eq+1:], true
		}
		if !isPacingFlag(name) {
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
		if name == "-Pause" || (name == "--delay" || name == "-delay") && delaySecondsTools[tool] {
			rendered = strconv.FormatFloat(wantMs/1000, 'f', 3, 64)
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
