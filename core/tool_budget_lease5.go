package core

// Lease next5 lane (26 Dec 2026): 55 lease-uncovered me se
// 6 cover -- zaproxy 5 (Network Rate Limit config, exact
// keys lab-persisted) + gowitness f1 (bounded-stdin file
// mode). Gate/approve/manual/scope untouched: zaproxy
// f2/f4 approve:exploit par hi hain, lease sirf rate slice
// deti hai, approve kabhi unlock nahi karti.
//
// zaproxy proof: official Rate Limit docs (zaproxy.org,
// 26 Dec): rule fields description/matchString/matchRegex/
// requestsPerSecond ("maximum number of requests per
// second")/groupBy/enable; limit HTTP/HTTPS traffic par
// host matcher se lagta hai. Lab (ZAP 2.17.1 Linux tar,
// network add-on 0.33.0, 26 Dec): -config
// network.ratelimit.rules.rule.* keys accepted aur
// config.xml me exactly ek rule persist hua
// (description/enabled/matchString/matchRegex/
// requestsPerSecond/groupBy default rule); zap.log me
// BaseHttpSender.sendRateLimited code path dikha.
// Timing spacing lab me measure NAHI hua: sandbox Java
// direct TCP intercept karta hai (tiny Java socket bhi
// "Other TCP connections is turned off" jawab paata hai,
// Python/Go local server theek chalte hain) -- ye caveat
// report me named hai, cover docs+config-persistence par
// hai, timing claim nahi. delayInMs deprecated hai, use
// nahi kiya. Derivation strict hai: ek hi rule, enabled,
// matchString == quickurl hostname, matchRegex=false,
// requestsPerSecond 1..5, threadPerHost=1, dusra -config
// key (proxy/automation widening) refuse. Rate =
// requestsPerSecond; partial grant par RewriteArgvRate
// wahi value grant par rewrite karta hai.
//
// gowitness proof: upstream 3.2.2 binary scan file --help
// (26 Dec): "Scan targets sourced from a file or stdin",
// -f - stdin, bare host par http+https dono prepend hote
// hain. Lab (26 Dec, local server, --threads 1, stdin
// 2 URL): har URL ek sequential Chrome page load
// (/ + subresource, /a + subresource), status 200;
// screenshot sandbox Chrome timeout se false raha --
// load count proven hai, screenshot success ka daava
// nahi. Bound derivation ke andar hai (next4 bounded-
// stdin precedent): page loads <=20, URL line=1 load,
// bare host line=2 loads (http+https), --threads
// explicit 1, --port/ports-collection widening refuse,
// file path (-f staged/...) refuse -- content derivation
// ko dikhta hi nahi. --delay screenshot delay hai, rate
// kabhi nahi (next2/next3 trap).

import (
	"net/url"
	"strconv"
	"strings"
)

// lease5MaxPageLoads bounds gowitness stdin page loads
// (next4 bounded-stdin 20 precedent).
const lease5MaxPageLoads = 20

// leaseNext5Rate reports the lease rate for the proven
// shapes below. Rate 1..5 (zaproxy requestsPerSecond),
// gowitness rate=1 page-load accounting.
func leaseNext5Rate(tool string, argv []string, stdin string) (int, bool) {
	switch tool {
	case "zaproxy":
		return lease5ZaproxyRate(argv)
	case "gowitness":
		if lease5GowitnessStdin(argv, stdin) {
			return 1, true
		}
	}
	return 0, false
}

func lease5ZaproxyRate(argv []string) (int, bool) {
	// Shape: -cmd, ek -quickurl URL, -config keys sirf
	// scanner.threadPerHost=1 + ek ratelimit rule.
	if !argvHasFlagBeforeTerminator(argv, "-cmd") { // NEXT16B
		return 0, false
	}
	if argvHasFlag(argv, "-daemon", "-autorun", "-quickprogress") {
		return 0, false
	}
	quickURL, ok := argvFlagValue(argv, "-quickurl")
	if !ok {
		return 0, false
	}
	u, err := url.Parse(strings.TrimSpace(quickURL))
	if err != nil || u.Hostname() == "" {
		return 0, false
	}
	host := strings.ToLower(u.Hostname())
	// Dusra URL token = dusra target, refuse.
	if succURLTokens(argv) != 1 {
		return 0, false
	}
	rule := map[string]string{}
	threadPerHost := ""
	for i := 0; i < len(argv); i++ {
		if argv[i] != "-config" {
			continue
		}
		if i+1 >= len(argv) {
			return 0, false
		}
		kv := argv[i+1]
		i++
		eq := strings.Index(kv, "=")
		if eq <= 0 {
			return 0, false
		}
		key, val := kv[:eq], kv[eq+1:]
		switch {
		case key == "scanner.threadPerHost":
			if threadPerHost != "" {
				return 0, false // duplicate config
			}
			threadPerHost = val
		case strings.HasPrefix(key, "network.ratelimit.rules.rule."):
			field := strings.TrimPrefix(key, "network.ratelimit.rules.rule.")
			switch field {
			case "description", "enabled", "matchString",
				"matchRegex", "requestsPerSecond":
				if _, dup := rule[field]; dup {
					return 0, false // duplicate = dusra rule?
				}
				rule[field] = val
			default:
				// groupBy samet koi aur field refuse:
				// lab me groupBy=host convert fail hua,
				// default rule (sab matching host ek
				// unit) hi proven shape hai.
				return 0, false
			}
		default:
			// Proxy/automation/etc config widening:
			// traffic kahin aur ja sakta hai, refuse.
			return 0, false
		}
	}
	if threadPerHost != "1" {
		return 0, false
	}
	if rule["description"] == "" || rule["enabled"] != "true" ||
		rule["matchRegex"] != "false" ||
		strings.ToLower(strings.TrimSpace(rule["matchString"])) != host {
		return 0, false
	}
	rps, err := strconv.Atoi(strings.TrimSpace(rule["requestsPerSecond"]))
	if err != nil || rps < 1 || rps > 5 {
		return 0, false
	}
	return rps, true
}

func lease5GowitnessStdin(argv []string, stdin string) bool {
	// scan file -f - (stdin) --threads 1 hi proven shape
	// hai; scan single next3 me covered hai, file path /
	// cidr / nmap / nessus named rehte hain.
	// NEXT138: scan-level flags subcommand se pehle --
	// "file" token kahin bhi, dusra subcommand refuse.
	hasFile := false
	for _, a := range argv {
		if a == "file" {
			hasFile = true
		}
		if a == "single" || a == "cidr" || a == "nmap" || a == "nessus" {
			return false
		}
	}
	if len(argv) < 3 || argv[1] != "scan" || !hasFile {
		return false
	}
	f, ok := argvFlagValue(argv, "-f")
	if !ok {
		f, ok = argvFlagValue(argv, "--file")
	}
	if !ok || strings.TrimSpace(f) != "-" {
		return false // file content derivation ko nahi dikhta
	}
	if argvHasFlag(argv, "--port", "--ports-small",
		"--ports-medium", "--ports-large", "--cidr",
		"--chrome-proxy", "--chrome-wss-url") {
		return false // port permutation / proxy widening
	}
	if !lease4ExplicitOne(argv, "--threads", "-t") {
		return false // absent default 6 parallel Chrome
	}
	loads := 0
	lines := lease4StdinLines(stdin)
	if len(lines) == 0 {
		return false
	}
	for _, line := range lines {
		if strings.Contains(line, "://") {
			loads++ // ek URL = ek page load, lab-proven
		} else {
			// Bare host: http+https dono prepend
			// (upstream help), 2 page loads.
			loads += 2
		}
		if loads > lease5MaxPageLoads {
			return false
		}
	}
	return true
}

// rewriteZaproxyRateForGrant sets the ratelimit rule's
// requestsPerSecond to the granted lease slice so a
// partial grant cannot be outrun (pacing rewrite
// precedent). Non-zaproxy argv untouched.
func rewriteZaproxyRateForGrant(argv []string, grant int) []string {
	if len(argv) == 0 || ToolNameFromArgv0(argv[0]) != "zaproxy" {
		return argv
	}
	if grant < 1 {
		grant = 1
	}
	out := append([]string{}, argv...)
	for i := 0; i+1 < len(out); i++ {
		if out[i] != "-config" {
			continue
		}
		const key = "network.ratelimit.rules.rule.requestsPerSecond="
		if strings.HasPrefix(out[i+1], key) {
			out[i+1] = key + strconv.Itoa(grant)
		}
	}
	return out
}
