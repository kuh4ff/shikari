package core

// Root-cause lane B (18 Dec 2026): tool execution wiring.
//
// Before this, only nuclei and dalfox reserved a subprocess rate
// lease and wrote a session-book tool-run record. Every other tool
// ran through one of three choke points (discovery.runToolCmd,
// external.runRecon/runResolvedTool, orchestrate runnerEnv.runTool)
// with a rate FLAG in argv but no reservation, no journal record,
// and empty output reported as plain success. Tools "ran" and the
// report could not show them, and parallel lanes could each run at
// the scope cap against one host.
//
// The choke points now derive the budget from the argv they are
// about to exec (rate flag + target hosts from URL args, host-flag
// values and stdin host/URL lines), reserve it exactly, journal the
// run, and label empty output DEGRADED. A tool with no rate flag or
// no identifiable target host is local/passive by construction and
// takes no lease; it is still journalled.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// rateFlagNames are argv flags that carry a req/sec budget. The
// value is the rate the tool will actually run at, so it is the
// slice the lease must reserve in full.
var rateFlagNames = map[string]bool{
	"-rl": true, "-rate": true, "--rate": true,
	"--rate-limit": true, "-rate-limit": true,
	"--max-rate": true, "-max-rate": true,
	// NEXT18: --ratelimit exact spelling orchestrate
	// merge pehle se rate flag manta hai; derivation
	// use ignore karti thi, duplicate --ratelimit 100
	// pin -rl 1 ke peeche chhup jata tha. Ab max-rate
	// hisaab me gin-ta hai (NEXT14 no-rate tool guard
	// waisa hi). --rateLimit/--maxrate variant trap hai.
	"--ratelimit": true, "-ratelimit": true,
}

// hostFlagNames are argv flags whose value is a target host/domain.
var hostFlagNames = map[string]bool{
	"-host": true, "--host": true, "-d": true, "--domain": true,
	"-domain": true, "--target": true,
}

var hostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// ToolNameFromArgv0 reduces a resolved binary path to the bare tool
// name (lowercase, no .exe/.bat/.cmd suffix) for journal records.
func ToolNameFromArgv0(argv0 string) string {
	base := filepath.Base(strings.TrimSpace(argv0))
	// Windows paths on a unix test host: filepath.Base does not split
	// on backslash there, so strip both separators manually.
	if i := strings.LastIndexAny(base, `\/`); i >= 0 {
		base = base[i+1:]
	}
	base = strings.ToLower(base)
	for _, suf := range []string{".exe", ".bat", ".cmd", ".sh"} {
		base = strings.TrimSuffix(base, suf)
	}
	if base == "" || base == "." {
		return "tool"
	}
	return base
}

// sensitiveToolOutput: tools whose stdout/stderr can carry raw
// secret values, cracked credentials or dumped data. Their journal
// record keeps argv/exit/duration/byte counts only; excerpts are
// suppressed entirely (redaction patterns are not a guarantee for
// arbitrary secret shapes).
var sensitiveToolOutput = map[string]bool{
	"jsluice": true, "jsleak": true, "jsubfinder": true,
	"gitleaks": true, "trufflehog": true, "secretz": true,
	"hashcat": true, "john": true, "hydra": true,
	"sqlmap": true, "ghauri": true, "nosqli": true,
	"commix":     true,
	"msfconsole": true, "metasploit": true,
}

// SensitiveToolOutput reports whether tool's output excerpts must
// never reach the journal.
func SensitiveToolOutput(tool string) bool {
	return sensitiveToolOutput[strings.ToLower(strings.TrimSpace(tool))]
}

// SensitiveToolOutputMode: suppression mode par hai, sirf naam
// par nahi. jsluice urls secret mode nahi hai (42.7KB urls
// output be-wajah suppressed tha); jsluice secrets hai.
// jsubfinder -s ke bina secret scan nahi. Raw secret kabhi
// journal nahi -- ye sirf non-secret mode ko kholta hai.
func SensitiveToolOutputMode(tool string, argv []string) bool {
	if !SensitiveToolOutput(tool) {
		return false
	}
	joined := " " + strings.Join(argv, " ") + " "
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "jsluice":
		return !strings.Contains(joined, " urls ")
	case "jsubfinder":
		return strings.Contains(joined, " -s ") || strings.Contains(joined, " --secrets ")
	}
	return true
}

// SecretProofExcerpt: value-free proof -- sha256 fingerprint,
// byte/line count, detector-type counts (type naam sirf).
func SecretProofExcerpt(tool string, data []byte) string {
	sum := sha256.Sum256(data)
	low := strings.ToLower(string(data))
	types := []string{}
	for _, t := range []string{"aws", "api-key", "apikey", "jwt", "private-key", "password", "token", "secret", "bearer", "github", "slack", "stripe"} {
		if n := strings.Count(low, t); n > 0 {
			types = append(types, fmt.Sprintf("%s:%d", t, n))
		}
	}
	lines := 0
	if len(data) > 0 {
		lines = strings.Count(string(data), "\n") + 1
	}
	return fmt.Sprintf("[suppressed: %s secret-bearing output, values kabhi journal nahi; sha256=%s bytes=%d lines=%d detector-types=%s; verdict=no pattern within stated coverage jab tak manifest poora na ho]",
		tool, hex.EncodeToString(sum[:])[:16], len(data), lines, strings.Join(types, ","))
}

// BudgetFromArgv extracts (hosts, rate) from a tool argv + stdin.
// ok=false means no lease applies: no rate flag (local/passive or
// unpinned tool) or no identifiable target host. Hosts come from
// URL arguments, host-flag values, and stdin lines that are URLs or
// bare hostnames (dnsx/httpx host lists, gau target). Stdin is
// capped so a huge wordlist cannot mint thousands of host gates.
func BudgetFromArgv(argv []string, stdin string) (hosts []string, rate int, ok bool) {
	seen := map[string]bool{}
	hostOverflow := false
	addHost := func(h string) {
		h = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(h, ".")))
		if h == "" || seen[h] {
			return
		}
		if !hostnameRe.MatchString(h) {
			return
		}
		if len(hosts) >= 500 {
			// NEXT33: 500 se zyada distinct host chup-
			// chaap kaatna bache host ko reserve hi
			// nahi karta tha -- overflow par refuse
			// whole (tool_budget_next33.go evidence).
			hostOverflow = true
			return
		}
		seen[h] = true
		hosts = append(hosts, h)
	}
	addURL := func(raw string) {
		if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Hostname() != "" {
			addHost(u.Hostname())
		}
	}
	tool := ""
	if len(argv) > 0 {
		tool = ToolNameFromArgv0(argv[0])
	}
	if hosts, rate, ok, handled := next147ExactLease(tool, argv, stdin); handled {
		// NEXT147: lease AK4 dnsrecon census shape +
		// jwt_tool -rt 60 exact proven shape
		// (tool_budget_next147.go evidence).
		return hosts, rate, ok
	}
	if hosts, rate, ok, handled := next138ExactLease(tool, argv, stdin); handled {
		// NEXT138: cdncheck -r scope-resolver / whois -h
		// scope-server exact proven shape
		// (tool_budget_next138.go evidence).
		return hosts, rate, ok
	}
	if hosts, rate, ok, handled := next129ExactLease(tool, argv, stdin); handled {
		// NEXT129: subjack -r resolvers / dnsrecon
		// srv|std,axfr -n --tcp / dig localhost exact
		// proven shape (tool_budget_next129.go).
		// Allowlist se bahar handled=false.
		return hosts, rate, ok
	}
	if hosts, rate, ok, handled := next120LocalhostLease(tool, argv, stdin); handled {
		// NEXT120: localhost lab surface par proven
		// passive shape (asnmap/cdncheck,
		// tool_budget_next120.go evidence).
		// Allowlist se bahar handled=false.
		return hosts, rate, ok
	}
	if hosts, rate, ok, handled := next118LocalhostLease(tool, argv, stdin); handled {
		// NEXT118: localhost lab surface par proven
		// passive shape (sigsubs/amass/alterx,
		// tool_budget_next118.go evidence).
		// Allowlist se bahar handled=false.
		return hosts, rate, ok
	}
	if hosts, rate, ok, handled := next117ExactLease(tool, argv, stdin); handled {
		// NEXT117: sigsubs -sE exact passive shape
		// (tool_budget_next117.go evidence). Allowlist
		// se bahar token handled=false, trap chain
		// waisi hi refuse karti hai.
		return hosts, rate, ok
	}
	if argvNext110Trap(argv) || stdinNext110Trap(argv, stdin) {
		// NEXT110: wrapper-round78/config-round81/rate-
		// round81/expansion-round73/daemon-round78/
		// negation-round75/list-round74/proxy-round72/
		// parallelism-round81/host-value-round76/
		// header-round75/env-round78/URL-normalization-
		// round73/syntax-round72/glued-long-round69/
		// host-flag-round69/stdin-round75/abbrev-round81
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next110.go).
		return nil, 0, false
	}
	if argvNext109Trap(argv) || stdinNext109Trap(argv, stdin) {
		// NEXT109: wrapper-round77/config-round80/rate-
		// round80/expansion-round72/daemon-round77/
		// negation-round74/list-round73/proxy-round71/
		// parallelism-round80/host-value-round75/
		// header-round74/env-round77/URL-normalization-
		// round72/syntax-round71/glued-long-round68/
		// host-flag-round68/stdin-round74/abbrev-round80
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next109.go).
		return nil, 0, false
	}
	if argvNext108Trap(argv) || stdinNext108Trap(argv, stdin) {
		// NEXT108: wrapper-round76/config-round79/rate-
		// round79/expansion-round71/daemon-round76/
		// negation-round73/list-round72/proxy-round70/
		// parallelism-round79/host-value-round74/
		// header-round73/env-round76/URL-normalization-
		// round71/syntax-round70/glued-long-round67/
		// host-flag-round67/stdin-round73/abbrev-round79
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next108.go).
		return nil, 0, false
	}
	if argvNext107Trap(argv) || stdinNext107Trap(argv, stdin) {
		// NEXT107: wrapper-round75/config-round78/rate-
		// round78/expansion-round70/daemon-round75/
		// negation-round72/list-round71/proxy-round69/
		// parallelism-round78/host-value-round73/
		// header-round72/env-round75/URL-normalization-
		// round70/syntax-round69/glued-long-round66/
		// host-flag-round66/stdin-round72/abbrev-round78
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next107.go).
		return nil, 0, false
	}
	if argvNext106Trap(argv) || stdinNext106Trap(argv, stdin) {
		// NEXT106: wrapper-round74/config-round77/rate-
		// round77/expansion-round69/daemon-round74/
		// negation-round71/list-round70/proxy-round68/
		// parallelism-round77/host-value-round72/
		// header-round71/env-round74/URL-normalization-
		// round69/syntax-round68/glued-long-round65/
		// host-flag-round65/stdin-round71/abbrev-round77
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next106.go).
		return nil, 0, false
	}
	if argvNext105Trap(argv) || stdinNext105Trap(argv, stdin) {
		// NEXT105: wrapper-round73/config-round76/rate-
		// round76/expansion-round68/daemon-round73/
		// negation-round70/list-round69/proxy-round67/
		// parallelism-round76/host-value-round71/
		// header-round70/env-round73/URL-normalization-
		// round68/syntax-round67/glued-long-round64/
		// host-flag-round64/stdin-round70/abbrev-round76
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next105.go).
		return nil, 0, false
	}
	if argvNext104Trap(argv) || stdinNext104Trap(argv, stdin) {
		// NEXT104: wrapper-round72/config-round75/rate-
		// round75/expansion-round67/daemon-round72/
		// negation-round69/list-round68/proxy-round66/
		// parallelism-round75/host-value-round70/
		// header-round69/env-round72/URL-normalization-
		// round67/syntax-round66/glued-long-round63/
		// host-flag-round63/stdin-round69/abbrev-round75
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next104.go).
		return nil, 0, false
	}
	if argvNext103Trap(argv) || stdinNext103Trap(argv, stdin) {
		// NEXT103: wrapper-round71/config-round74/rate-
		// round74/expansion-round66/daemon-round71/
		// negation-round68/list-round67/proxy-round65/
		// parallelism-round74/host-value-round69/
		// header-round68/env-round71/URL-normalization-
		// round66/syntax-round65/glued-long-round62/
		// host-flag-round62/stdin-round68/abbrev-round74
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next103.go).
		return nil, 0, false
	}
	if argvNext102Trap(argv) || stdinNext102Trap(argv, stdin) {
		// NEXT102: wrapper-round70/config-round73/rate-
		// round73/expansion-round65/daemon-round70/
		// negation-round67/list-round66/proxy-round64/
		// parallelism-round73/host-value-round68/
		// header-round67/env-round70/URL-normalization-
		// round65/syntax-round64/glued-long-round61/
		// host-flag-round61/stdin-round67/abbrev-round73
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next102.go).
		return nil, 0, false
	}
	if argvNext101Trap(argv) || stdinNext101Trap(argv, stdin) {
		// NEXT101: wrapper-round69/config-round72/rate-
		// round72/expansion-round64/daemon-round69/
		// negation-round66/list-round65/proxy-round63/
		// parallelism-round72/host-value-round67/
		// header-round66/env-round69/URL-normalization-
		// round64/syntax-round63/glued-long-round60/
		// host-flag-round60/stdin-round66/abbrev-round72
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next101.go).
		return nil, 0, false
	}
	if argvNext100Trap(argv) || stdinNext100Trap(argv, stdin) {
		// NEXT100: wrapper-round68/config-round71/rate-
		// round71/expansion-round63/daemon-round68/
		// negation-round65/list-round64/proxy-round62/
		// parallelism-round71/host-value-round66/
		// header-round65/env-round68/URL-normalization-
		// round63/syntax-round62/glued-long-round59/
		// host-flag-round59/stdin-round65/abbrev-round71
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next100.go).
		return nil, 0, false
	}
	if argvNext99Trap(argv) || stdinNext99Trap(argv, stdin) {
		// NEXT99: wrapper-round67/config-round70/rate-
		// round70/expansion-round62/daemon-round67/
		// negation-round64/list-round63/proxy-round61/
		// parallelism-round70/host-value-round65/
		// header-round64/env-round67/URL-normalization-
		// round62/syntax-round61/glued-long-round58/
		// host-flag-round58/stdin-round64/abbrev-round70
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next99.go).
		return nil, 0, false
	}
	if argvNext98Trap(argv) || stdinNext98Trap(argv, stdin) {
		// NEXT98: wrapper-round66/config-round69/rate-
		// round69/expansion-round61/daemon-round66/
		// negation-round63/list-round62/proxy-round60/
		// parallelism-round69/host-value-round64/
		// header-round63/env-round66/URL-normalization-
		// round61/syntax-round60/glued-long-round57/
		// host-flag-round57/stdin-round63/abbrev-round69
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next98.go).
		return nil, 0, false
	}
	if argvNext97Trap(argv) || stdinNext97Trap(argv, stdin) {
		// NEXT97: wrapper-round65/config-round68/rate-
		// round68/expansion-round60/daemon-round65/
		// negation-round62/list-round61/proxy-round59/
		// parallelism-round68/host-value-round63/
		// header-round62/env-round65/URL-normalization-
		// round60/syntax-round59/glued-long-round56/
		// host-flag-round56/stdin-round62/abbrev-round68
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next97.go).
		return nil, 0, false
	}
	if argvNext96Trap(argv) || stdinNext96Trap(argv, stdin) {
		// NEXT96: wrapper-round64/config-round67/rate-
		// round67/expansion-round59/daemon-round64/
		// negation-round61/list-round60/proxy-round58/
		// parallelism-round67/host-value-round62/
		// header-round61/env-round64/URL-normalization-
		// round59/syntax-round58/glued-long-round55/
		// host-flag-round55/stdin-round61/abbrev-round67
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next96.go).
		return nil, 0, false
	}
	if argvNext95Trap(argv) || stdinNext95Trap(argv, stdin) {
		// NEXT95: wrapper-round63/config-round66/rate-
		// round66/expansion-round58/daemon-round63/
		// negation-round60/list-round59/proxy-round57/
		// parallelism-round66/host-value-round61/
		// header-round60/env-round63/URL-normalization-
		// round58/syntax-round57/glued-long-round54/
		// host-flag-round54/stdin-round60/abbrev-round66
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next95.go).
		return nil, 0, false
	}
	if argvNext94Trap(argv) || stdinNext94Trap(argv, stdin) {
		// NEXT94: wrapper-round62/config-round65/rate-
		// round65/expansion-round57/daemon-round62/
		// negation-round59/list-round58/proxy-round56/
		// parallelism-round65/host-value-round60/
		// header-round59/env-round62/URL-normalization-
		// round57/syntax-round56/glued-long-round53/
		// host-flag-round53/stdin-round59/abbrev-round65
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next94.go).
		return nil, 0, false
	}
	if argvNext93Trap(argv) || stdinNext93Trap(argv, stdin) {
		// NEXT93: wrapper-round61/config-round64/rate-
		// round64/expansion-round56/daemon-round61/
		// negation-round58/list-round57/proxy-round55/
		// parallelism-round64/host-value-round59/
		// header-round58/env-round61/URL-normalization-
		// round56/syntax-round55/glued-long-round52/
		// host-flag-round52/stdin-round58/abbrev-round64
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next93.go).
		return nil, 0, false
	}
	if argvNext92Trap(argv) || stdinNext92Trap(argv, stdin) {
		// NEXT92: wrapper-round60/config-round63/rate-
		// round63/expansion-round55/daemon-round60/
		// negation-round57/list-round56/proxy-round54/
		// parallelism-round63/host-value-round58/
		// header-round57/env-round60/URL-normalization-
		// round55/syntax-round54/glued-long-round51/
		// host-flag-round51/stdin-round57/abbrev-round63
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next92.go).
		return nil, 0, false
	}
	if argvNext91Trap(argv) || stdinNext91Trap(argv, stdin) {
		// NEXT91: wrapper-round59/config-round62/rate-
		// round62/expansion-round54/daemon-round59/
		// negation-round56/list-round55/proxy-round53/
		// parallelism-round62/host-value-round57/
		// header-round56/env-round59/URL-normalization-
		// round54/syntax-round53/glued-long-round50/
		// host-flag-round50/stdin-round56/abbrev-round62
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next91.go).
		return nil, 0, false
	}
	if argvNext90Trap(argv) || stdinNext90Trap(argv, stdin) {
		// NEXT90: wrapper-round58/config-round61/rate-
		// round61/expansion-round53/daemon-round58/
		// negation-round55/list-round54/proxy-round52/
		// parallelism-round61/host-value-round56/
		// header-round55/env-round58/URL-normalization-
		// round53/syntax-round52/glued-long-round49/
		// host-flag-round49/stdin-round55/abbrev-round61
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next90.go).
		return nil, 0, false
	}
	if argvNext89Trap(argv) || stdinNext89Trap(argv, stdin) {
		// NEXT89: wrapper-round57/config-round60/rate-
		// round60/expansion-round52/daemon-round57/
		// negation-round54/list-round53/proxy-round51/
		// parallelism-round60/host-value-round55/
		// header-round54/env-round57/URL-normalization-
		// round52/syntax-round51/glued-long-round48/
		// host-flag-round48/stdin-round54/abbrev-round60
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next89.go).
		return nil, 0, false
	}
	if argvNext88Trap(argv) || stdinNext88Trap(argv, stdin) {
		// NEXT88: wrapper-round56/config-round59/rate-
		// round59/expansion-round51/daemon-round56/
		// negation-round53/list-round52/proxy-round50/
		// parallelism-round59/host-value-round54/
		// header-round53/env-round56/URL-normalization-
		// round51/syntax-round50/glued-long-round47/
		// host-flag-round47/stdin-round53/abbrev-round59
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next88.go).
		return nil, 0, false
	}
	if argvNext87Trap(argv) || stdinNext87Trap(argv, stdin) {
		// NEXT87: wrapper-round55/config-round58/rate-
		// round58/expansion-round50/daemon-round55/
		// negation-round52/list-round51/proxy-round49/
		// parallelism-round58/host-value-round53/
		// header-round52/env-round55/URL-normalization-
		// round50/syntax-round49/glued-long-round46/
		// host-flag-round46/stdin-round52/abbrev-round58
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next87.go).
		return nil, 0, false
	}
	if argvNext86Trap(argv) || stdinNext86Trap(argv, stdin) {
		// NEXT86: wrapper-round54/config-round57/rate-
		// round57/expansion-round49/daemon-round54/
		// negation-round51/list-round50/proxy-round48/
		// parallelism-round57/host-value-round52/
		// header-round51/env-round54/URL-normalization-
		// round49/syntax-round48/glued-long-round45/
		// host-flag-round45/stdin-round51/abbrev-round57
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next86.go).
		return nil, 0, false
	}
	if argvNext85Trap(argv) || stdinNext85Trap(argv, stdin) {
		// NEXT85: wrapper-round53/config-round56/rate-
		// round56/expansion-round48/daemon-round53/
		// negation-round50/list-round49/proxy-round47/
		// parallelism-round56/host-value-round51/
		// header-round50/env-round53/URL-normalization-
		// round48/syntax-round47/glued-long-round44/
		// host-flag-round44/stdin-round50/abbrev-round56
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next85.go).
		return nil, 0, false
	}
	if argvNext84Trap(argv) || stdinNext84Trap(argv, stdin) {
		// NEXT84: wrapper-round52/config-round55/rate-
		// round55/expansion-round47/daemon-round52/
		// negation-round49/list-round48/proxy-round46/
		// parallelism-round55/host-value-round50/
		// header-round49/env-round52/URL-normalization-
		// round47/syntax-round46/glued-long-round43/
		// host-flag-round43/stdin-round49/abbrev-round55
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next84.go).
		return nil, 0, false
	}
	if argvNext83Trap(argv) || stdinNext83Trap(argv, stdin) {
		// NEXT83: wrapper-round51/config-round54/rate-
		// round54/expansion-round46/daemon-round51/
		// negation-round48/list-round47/proxy-round45/
		// parallelism-round54/host-value-round49/
		// header-round48/env-round51/URL-normalization-
		// round46/syntax-round45/glued-long-round42/
		// host-flag-round42/stdin-round48/abbrev-round54
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next83.go).
		return nil, 0, false
	}
	if argvNext82Trap(argv) || stdinNext82Trap(argv, stdin) {
		// NEXT82: wrapper-round50/config-round53/rate-
		// round53/expansion-round45/daemon-round50/
		// negation-round47/list-round46/proxy-round44/
		// parallelism-round53/host-value-round48/
		// header-round47/env-round50/URL-normalization-
		// round45/syntax-round44/glued-long-round41/
		// host-flag-round41/stdin-round47/abbrev-round53
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next82.go).
		return nil, 0, false
	}
	if argvNext81Trap(argv) || stdinNext81Trap(argv, stdin) {
		// NEXT81: wrapper-round49/config-round52/rate-
		// round52/expansion-round44/daemon-round49/
		// negation-round46/list-round45/proxy-round43/
		// parallelism-round52/host-value-round47/
		// header-round46/env-round49/URL-normalization-
		// round44/syntax-round43/glued-long-round40/
		// host-flag-round40/stdin-round46/abbrev-round52
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next81.go).
		return nil, 0, false
	}
	if argvNext80Trap(argv) || stdinNext80Trap(argv, stdin) {
		// NEXT80: wrapper-round48/config-round51/rate-
		// round51/expansion-round43/daemon-round48/
		// negation-round45/list-round44/proxy-round42/
		// parallelism-round51/host-value-round46/
		// header-round45/env-round48/URL-normalization-
		// round43/syntax-round42/glued-long-round39/
		// host-flag-round39/stdin-round45/abbrev-round51
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next80.go).
		return nil, 0, false
	}
	if argvNext79Trap(argv) || stdinNext79Trap(argv, stdin) {
		// NEXT79: wrapper-round47/config-round50/rate-
		// round50/expansion-round42/daemon-round47/
		// negation-round44/list-round43/proxy-round41/
		// parallelism-round50/host-value-round45/
		// header-round44/env-round47/URL-normalization-
		// round42/syntax-round41/glued-long-round38/
		// host-flag-round38/stdin-round44/abbrev-round50
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next79.go).
		return nil, 0, false
	}
	if argvNext78Trap(argv) || stdinNext78Trap(argv, stdin) {
		// NEXT78: wrapper-round46/config-round49/rate-
		// round49/expansion-round41/daemon-round46/
		// negation-round43/list-round42/proxy-round40/
		// parallelism-round49/host-value-round44/
		// header-round43/env-round46/URL-normalization-
		// round41/syntax-round40/glued-long-round37/
		// host-flag-round37/stdin-round43/abbrev-round49
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next78.go).
		return nil, 0, false
	}
	if argvNext77Trap(argv) || stdinNext77Trap(argv, stdin) {
		// NEXT77: wrapper-round45/config-round48/rate-
		// round48/expansion-round40/daemon-round45/
		// negation-round42/list-round41/proxy-round39/
		// parallelism-round48/host-value-round43/
		// header-round42/env-round45/URL-normalization-
		// round40/syntax-round39/glued-long-round36/
		// host-flag-round36/stdin-round42/abbrev-round48
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next77.go).
		return nil, 0, false
	}
	if argvNext76Trap(argv) || stdinNext76Trap(argv, stdin) {
		// NEXT76: wrapper-round44/config-round47/rate-
		// round47/expansion-round39/daemon-round44/
		// negation-round41/list-round40/proxy-round38/
		// parallelism-round47/host-value-round42/
		// header-round41/env-round44/URL-normalization-
		// round39/syntax-round38/glued-long-round35/
		// host-flag-round35/stdin-round41/abbrev-round47
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next76.go).
		return nil, 0, false
	}
	if argvNext75Trap(argv) || stdinNext75Trap(argv, stdin) {
		// NEXT75: wrapper-round43/config-round46/rate-
		// round46/expansion-round38/daemon-round43/
		// negation-round40/list-round39/proxy-round37/
		// parallelism-round46/host-value-round41/
		// header-round40/env-round43/URL-normalization-
		// round38/syntax-round37/glued-long-round34/
		// host-flag-round34/stdin-round40/abbrev-round46
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next75.go).
		return nil, 0, false
	}
	if argvNext74Trap(argv) || stdinNext74Trap(argv, stdin) {
		// NEXT74: wrapper-round42/config-round45/rate-
		// round45/expansion-round37/daemon-round42/
		// negation-round39/list-round38/proxy-round36/
		// parallelism-round45/host-value-round40/
		// header-round39/env-round42/URL-normalization-
		// round37/syntax-round36/glued-long-round33/
		// host-flag-round33/stdin-round39/abbrev-round45
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next74.go).
		return nil, 0, false
	}
	if argvNext73Trap(argv) || stdinNext73Trap(argv, stdin) {
		// NEXT73: wrapper-round41/config-round44/rate-
		// round44/expansion-round36/daemon-round41/
		// negation-round38/list-round37/proxy-round35/
		// parallelism-round44/host-value-round39/
		// header-round38/env-round41/URL-normalization-
		// round36/syntax-round35/glued-long-round32/
		// host-flag-round32/stdin-round38/abbrev-round44
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next73.go).
		return nil, 0, false
	}
	if argvNext72Trap(argv) || stdinNext72Trap(argv, stdin) {
		// NEXT72: wrapper-round40/config-round43/rate-
		// round43/expansion-round35/daemon-round40/
		// negation-round37/list-round36/proxy-round34/
		// parallelism-round43/host-value-round38/
		// header-round37/env-round40/URL-normalization-
		// round35/syntax-round34/glued-long-round31/
		// host-flag-round31/stdin-round37/abbrev-round43
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next72.go).
		return nil, 0, false
	}
	if argvNext71Trap(argv) || stdinNext71Trap(argv, stdin) {
		// NEXT71: wrapper-round39/config-round42/rate-
		// round42/expansion-round34/daemon-round39/
		// negation-round36/list-round35/proxy-round33/
		// parallelism-round42/host-value-round37/
		// header-round36/env-round39/URL-normalization-
		// round34/syntax-round33/glued-long-round30/
		// host-flag-round30/stdin-round36/abbrev-round42
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next71.go).
		return nil, 0, false
	}
	if argvNext70Trap(argv) || stdinNext70Trap(argv, stdin) {
		// NEXT70: wrapper-round37/config-round40/rate-
		// round40/expansion-round32/daemon-round37/
		// negation-round34/list-round33/proxy-round31/
		// parallelism-round40/host-value-round35/
		// header-round34/env-round37/URL-normalization-
		// round32/syntax-round31/glued-long-round28/
		// host-flag-round28/stdin-round34/abbrev-round40
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next70.go).
		return nil, 0, false
	}
	if argvNext69Trap(argv) || stdinNext69Trap(argv, stdin) {
		// NEXT69: wrapper-round37/config-round40/rate-
		// round40/expansion-round32/daemon-round37/
		// negation-round34/list-round33/proxy-round31/
		// parallelism-round40/host-value-round35/
		// header-round34/env-round37/URL-normalization-
		// round32/syntax-round31/glued-long-round28/
		// host-flag-round28/stdin-round34/abbrev-round40
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next69.go).
		return nil, 0, false
	}
	if argvNext68Trap(argv) || stdinNext68Trap(argv, stdin) {
		// NEXT68: wrapper-round36/config-round39/rate-
		// round39/expansion-round31/daemon-round36/
		// negation-round33/list-round32/proxy-round30/
		// parallelism-round39/host-value-round34/
		// header-round33/env-round36/URL-normalization-
		// round31/syntax-round30/glued-long-round27/
		// host-flag-round27/stdin-round33/abbrev-round39
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next68.go).
		return nil, 0, false
	}
	if argvNext67Trap(argv) || stdinNext67Trap(argv, stdin) {
		// NEXT67: wrapper-round35/config-round38/rate-
		// round38/expansion-round30/daemon-round35/
		// negation-round32/list-round31/proxy-round29/
		// parallelism-round38/host-value-round33/
		// header-round32/env-round35/URL-normalization-
		// round30/syntax-round29/glued-long-round26/
		// host-flag-round26/stdin-round32/abbrev-round38
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next67.go).
		return nil, 0, false
	}
	if argvNext66Trap(argv) || stdinNext66Trap(argv, stdin) {
		// NEXT66: wrapper-round34/config-round37/rate-
		// round37/expansion-round29/daemon-round34/
		// negation-round31/list-round30/proxy-round28/
		// parallelism-round37/host-value-round32/
		// header-round31/env-round34/URL-normalization-
		// round29/syntax-round28/glued-long-round25/
		// host-flag-round25/stdin-round31/abbrev-round37
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next66.go).
		return nil, 0, false
	}
	if argvNext65Trap(argv) || stdinNext65Trap(argv, stdin) {
		// NEXT65: wrapper-round33/config-round36/rate-
		// round36/expansion-round28/daemon-round33/
		// negation-round30/list-round29/proxy-round27/
		// parallelism-round36/host-value-round31/
		// header-round30/env-round33/URL-normalization-
		// round28/syntax-round27/glued-long-round24/
		// host-flag-round24/stdin-round30/abbrev-round36
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next65.go).
		return nil, 0, false
	}
	if argvNext64Trap(argv) || stdinNext64Trap(argv, stdin) {
		// NEXT64: wrapper-round32/config-round35/rate-
		// round35/expansion-round27/daemon-round32/
		// negation-round29/list-round28/proxy-round26/
		// parallelism-round35/host-value-round30/
		// header-round29/env-round32/URL-normalization-
		// round27/syntax-round26/glued-long-round23/
		// host-flag-round23/stdin-round29/abbrev-round35
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next64.go).
		return nil, 0, false
	}
	if argvNext63Trap(argv) || stdinNext63Trap(argv, stdin) {
		// NEXT63: wrapper-round31/config-round34/rate-
		// round34/expansion-round26/daemon-round31/
		// negation-round28/list-round27/proxy-round25/
		// parallelism-round34/host-value-round29/
		// header-round28/env-round31/URL-normalization-
		// round26/syntax-round25/glued-long-round22/
		// host-flag-round22/stdin-round28/abbrev-round34
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next63.go).
		return nil, 0, false
	}
	if argvNext62Trap(argv) || stdinNext62Trap(argv, stdin) {
		// NEXT62: wrapper-round30/config-round33/rate-
		// round33/expansion-round25/daemon-round30/
		// negation-round27/list-round26/proxy-round24/
		// parallelism-round33/host-value-round28/
		// header-round27/env-round30/URL-normalization-
		// round25/syntax-round24/glued-long-round21/
		// host-flag-round21/stdin-round27/abbrev-round33
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next62.go).
		return nil, 0, false
	}
	if argvNext61Trap(argv) || stdinNext61Trap(argv, stdin) {
		// NEXT61: wrapper-round29/config-round32/rate-
		// round32/expansion-round24/daemon-round29/
		// negation-round26/list-round25/proxy-round23/
		// parallelism-round32/host-value-round27/
		// header-round26/env-round29/URL-normalization-
		// round24/syntax-round23/glued-long-round20/
		// host-flag-round20/stdin-round26/abbrev-round32
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next61.go).
		return nil, 0, false
	}
	if argvNext60Trap(argv) || stdinNext60Trap(argv, stdin) {
		// NEXT60: wrapper-round28/config-round31/rate-
		// round31/expansion-round23/daemon-round28/
		// negation-round25/list-round24/proxy-round22/
		// parallelism-round31/host-value-round26/
		// header-round25/env-round28/URL-normalization-
		// round23/syntax-round22/glued-long-round19/
		// host-flag-round19/stdin-round25/abbrev-round31
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next60.go).
		return nil, 0, false
	}
	if argvNext59Trap(argv) || stdinNext59Trap(argv, stdin) {
		// NEXT59: wrapper-round27/config-round30/rate-
		// round30/expansion-round22/daemon-round27/
		// negation-round24/list-round23/proxy-round21/
		// parallelism-round30/host-value-round25/
		// header-round24/env-round27/URL-normalization-
		// round22/syntax-round21/glued-long-round18/
		// host-flag-round18/stdin-round24/abbrev-round30
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next59.go).
		return nil, 0, false
	}
	if argvNext58Trap(argv) || stdinNext58Trap(argv, stdin) {
		// NEXT58: wrapper-round26/config-round29/rate-
		// round29/expansion-round21/daemon-round26/
		// negation-round23/list-round22/proxy-round20/
		// parallelism-round29/host-value-round24/
		// header-round23/env-round26/URL-normalization-
		// round21/syntax-round20/glued-long-round17/
		// host-flag-round17/stdin-round23/abbrev-round29
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next58.go).
		return nil, 0, false
	}
	if argvNext57Trap(argv) || stdinNext57Trap(argv, stdin) {
		// NEXT57: wrapper-round25/config-round28/rate-
		// round28/expansion-round20/daemon-round25/
		// negation-round22/list-round21/proxy-round19/
		// parallelism-round28/host-value-round23/
		// header-round22/env-round25/URL-normalization-
		// round20/syntax-round19/glued-long-round16/
		// host-flag-round16/stdin-round22/abbrev-round28
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next57.go).
		return nil, 0, false
	}
	if argvNext56Trap(argv) || stdinNext56Trap(argv, stdin) {
		// NEXT56: wrapper-round24/config-round27/rate-
		// round27/expansion-round19/daemon-round24/
		// negation-round21/list-round20/proxy-round18/
		// parallelism-round27/host-value-round22/
		// header-round21/env-round24/URL-normalization-
		// round19/syntax-round18/glued-long-round15/
		// host-flag-round15/stdin-round21/abbrev-round27
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next56.go).
		return nil, 0, false
	}
	if argvNext55Trap(argv) || stdinNext55Trap(argv, stdin) {
		// NEXT55: wrapper-round23/config-round26/rate-
		// round26/expansion-round18/daemon-round23/
		// negation-round20/list-round19/proxy-round17/
		// parallelism-round26/host-value-round21/
		// header-round20/env-round23/URL-normalization-
		// round18/syntax-round17/glued-long-round14/
		// host-flag-round14/stdin-round20/abbrev-round26
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next55.go).
		return nil, 0, false
	}
	if argvNext54Trap(argv) || stdinNext54Trap(argv, stdin) {
		// NEXT54: wrapper-round22/config-round25/rate-
		// round25/expansion-round17/daemon-round22/
		// negation-round19/list-round18/proxy-round16/
		// parallelism-round25/host-value-round20/
		// header-round19/env-round22/URL-normalization-
		// round17/syntax-round16/glued-long-round13/
		// host-flag-round13/stdin-round19/abbrev-round25
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next54.go).
		return nil, 0, false
	}
	if argvNext53Trap(argv) || stdinNext53Trap(argv, stdin) {
		// NEXT53: wrapper-round21/config-round24/rate-
		// round24/expansion-round16/daemon-round21/
		// negation-round18/list-round17/proxy-round15/
		// parallelism-round24/host-value-round19/
		// header-round18/env-round21/URL-normalization-
		// round16/syntax-round15/glued-long-round12/
		// host-flag-round12/stdin-round18/abbrev-round24
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next53.go).
		return nil, 0, false
	}
	if argvNext52Trap(argv) || stdinNext52Trap(argv, stdin) {
		// NEXT52: wrapper-round20/config-round23/rate-
		// round23/expansion-round15/daemon-round20/
		// negation-round17/list-round16/proxy-round14/
		// parallelism-round23/host-value-round18/
		// header-round17/env-round20/URL-normalization-
		// round15/syntax-round14/glued-long-round11/
		// host-flag-round11/stdin-round17/abbrev-round23
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next52.go).
		return nil, 0, false
	}
	if argvNext51Trap(argv) || stdinNext51Trap(argv, stdin) {
		// NEXT51: wrapper-round19/config-round22/rate-
		// round22/expansion-round14/daemon-round19/
		// negation-round16/list-round15/proxy-round13/
		// parallelism-round22/host-value-round17/
		// header-round16/env-round19/URL-normalization-
		// round14/syntax-round13/glued-long-round10/
		// host-flag-round10/stdin-round16/abbrev-round22
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next51.go).
		return nil, 0, false
	}
	if argvNext50Trap(argv) || stdinNext50Trap(argv, stdin) {
		// NEXT50: wrapper-round18/config-round21/rate-
		// round21/expansion-round13/daemon-round18/
		// negation-round15/list-round14/proxy-round12/
		// parallelism-round21/host-value-round16/
		// header-round15/env-round18/URL-normalization-
		// round13/syntax-round12/glued-long-round9/
		// host-flag-round9/stdin-round15/abbrev-round21
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next50.go).
		return nil, 0, false
	}
	if argvNext49Trap(argv) || stdinNext49Trap(argv, stdin) {
		// NEXT49: wrapper-round17/config-round20/rate-
		// round20/expansion-round12/daemon-round17/
		// negation-round14/list-round13/proxy-round11/
		// parallelism-round20/host-value-round15/
		// header-round14/env-round17/URL-normalization-
		// round12/syntax-round11/glued-long-round8/
		// host-flag-round8/stdin-round14/abbrev-round20
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next49.go).
		return nil, 0, false
	}
	if argvNext48Trap(argv) || stdinNext48Trap(argv, stdin) {
		// NEXT48: wrapper-round16/config-round19/rate-
		// round19/expansion-round11/daemon-round16/
		// negation-round13/list-round12/proxy-round10/
		// parallelism-round19/host-value-round14/
		// header-round13/env-round16/URL-normalization-
		// round11/syntax-round10/glued-long-round7/
		// host-flag-round7/stdin-round13/abbrev-round19
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next48.go).
		return nil, 0, false
	}
	if argvNext47Trap(argv) || stdinNext47Trap(argv, stdin) {
		// NEXT47: wrapper-round15/config-round18/rate-
		// round18/expansion-round10/daemon-round15/
		// negation-round12/list-round11/proxy-round9/
		// parallelism-round18/host-value-round13/
		// header-round12/env-round15/URL-normalization-
		// round10/syntax-round9/glued-long-round6/
		// host-flag-round6/stdin-round12/abbrev-round18
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next47.go).
		return nil, 0, false
	}
	if argvNext46Trap(argv) || stdinNext46Trap(argv, stdin) {
		// NEXT46: wrapper-round14/config-round17/rate-
		// round17/expansion-round9/daemon-round14/
		// negation-round11/list-round10/proxy-round8/
		// parallelism-round17/host-value-round12/
		// header-round11/env-round14/URL-normalization-
		// round9/syntax-round8/glued-long-round5/
		// host-flag-round5/stdin-round11/abbrev-round17
		// shape bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next46.go).
		return nil, 0, false
	}
	if argvNext45Trap(argv) || stdinNext45Trap(argv, stdin) {
		// NEXT45: wrapper-round13/config-round16/rate-
		// round16/expansion-round8/daemon-round13/
		// negation-round10/list-round9/proxy-round7/
		// auth-round7/parallelism-round16/host-value-
		// round11/header-round10/env-round13/URL-
		// normalization-round8/syntax-round7/glued-
		// long-round4/host-flag-round4/stdin-round10/
		// abbrev-round16 shape bound ko argv se bahar
		// le jaata hai -- refuse whole
		// (tool_budget_next45.go).
		return nil, 0, false
	}
	if argvNext44Trap(argv) || stdinNext44Trap(argv, stdin) {
		// NEXT44: wrapper-round12/config-round15/rate-
		// round15/expansion-round7/daemon-round12/
		// negation-round9/list-round8/proxy-round6/
		// auth-round6/parallelism-round15/host-value-
		// round10/header-round9/env-round12/URL-
		// normalization-round7/syntax-round6/glued-
		// long-round3/host-flag-round3/stdin-round9/
		// abbrev-round15 shape bound ko argv se bahar
		// le jaata hai -- refuse whole
		// (tool_budget_next44.go).
		return nil, 0, false
	}
	if argvNext43Trap(argv) || stdinNext43Trap(argv, stdin) {
		// NEXT43: wrapper-round11/config-round14/rate-
		// round14/expansion-round6/daemon-round11/
		// negation-round8/list-round7/proxy-round5/
		// auth-round5/parallelism-round14/host-value-
		// round9/header-round8/env-round11/URL-
		// normalization-round6/syntax-round5/attached-
		// short-round2/host-flag-round2/stdin-round8/
		// abbrev-round14 shape bound ko argv se bahar
		// le jaata hai -- refuse whole
		// (tool_budget_next43.go).
		return nil, 0, false
	}
	if argvNext42Trap(argv) || stdinNext42Trap(argv, stdin) {
		// NEXT42: wrapper-round10/config-round13/rate-
		// round13/expansion-round5/daemon-round10/
		// negation-round7/list-round6/proxy-round4/
		// auth-round4/parallelism-round13/host-value-
		// round8/header-round7/env-round10/URL-
		// normalization-round5/syntax-round4/attached-
		// short/stdin-round7/abbrev-round13 shape bound
		// ko argv se bahar le jaata hai -- refuse whole
		// (tool_budget_next42.go).
		return nil, 0, false
	}
	if argvNext41Trap(argv) || stdinNext41Trap(argv, stdin) {
		// NEXT41: wrapper-round9/config-round12/rate-
		// round12/expansion-round4/daemon-round9/
		// negation-round6/list-round5/fuzz-round3/
		// proxy-round3/ua-schema-round3/parallelism-
		// round12/host-value-round7/header-round6/env-
		// round9/URL-normalization-round4/syntax-
		// round3/stdin-round6/abbrev-round12 shape
		// bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next41.go).
		return nil, 0, false
	}
	if argvNext40Trap(argv) || stdinNext40Trap(argv, stdin) {
		// NEXT40: wrapper-round8/config-round11/rate-
		// round11/expansion-round3/daemon-round8/
		// negation-round5/list-round4/fuzz-round2/
		// proxy-round2/ua-schema-round2/parallelism-
		// round11/host-value-round6/header-round5/env-
		// round8/URL-normalization-round3/syntax-
		// round2/stdin-round5/abbrev-round11 shape
		// bound ko argv se bahar le jaata hai --
		// refuse whole (tool_budget_next40.go).
		return nil, 0, false
	}
	if argvNext39Trap(argv) || stdinNext39Trap(argv, stdin) {
		// NEXT39: config-code-load-round10/rate-
		// round10/expansion-round2/daemon-round7/
		// negation-round4/list-round3/fuzz-grammar/
		// proxy-rotation/ua-spec/parallelism-round10/
		// host-value-round5/header-round4/env-round7/
		// URL-host-normalization-round2/syntax-wrapper/
		// stdin-round4/abbrev-round10 shape bound ko
		// argv se bahar le jaata hai -- refuse whole
		// (tool_budget_next39.go).
		return nil, 0, false
	}
	if argvNext38Trap(argv) || stdinNext38Trap(argv, stdin) {
		// NEXT38: wrapper-round6/config-code-load-
		// round9/rate-round9/expansion-depth-scope/
		// parallelism-queue-round9/daemon-round6/host-
		// value-round4/header-round3/env-round6/URL-
		// host-normalization/host-separator/reparse-
		// syntax/abbrev-round9 shape bound ko argv se
		// bahar le jaata hai -- refuse whole
		// (tool_budget_next38.go).
		return nil, 0, false
	}
	if argvNext37Trap(argv) || stdinNext37Trap(argv, stdin) {
		// NEXT37: wrapper-round5/rate-synonym-round8/
		// expansion/multiplier/parallelism-round8/
		// daemon-round5/negation/list-file-round2/
		// code-load-round8/count-round3/host-value-
		// round3/header/env-round5/dotted-aton/flag-
		// syntax/stdin-round3/abbrev-round8 shape bound
		// ko argv se bahar le jaata hai -- refuse whole
		// (tool_budget_next37.go).
		return nil, 0, false
	}
	if argvNext36Trap(argv) || stdinNext36Trap(argv, stdin) {
		// NEXT36: wrapper-round4/request-def/rate-
		// synonym-round7/daemon-round4/host-value-
		// round2/header/env-round4/negation/list-file/
		// count-round2/aton-IP/stdin-round2/colon/
		// slash/abbrev-round7 shape bound ko argv se
		// bahar le jaata hai -- refuse whole
		// (tool_budget_next36.go).
		return nil, 0, false
	}
	if argvNext35Trap(argv) || stdinNext35Trap(argv, stdin) {
		// NEXT35: wrapper-round3/eq-URL/host-form/
		// vhost/endpoint-value/redirect-round2/
		// workflow/count/daemon-round3/env-round3/
		// stdin/abbrev-round6 shape bound ko argv se
		// bahar le jaata hai -- refuse whole
		// (tool_budget_next35.go).
		return nil, 0, false
	}
	if argvNext34Trap(argv) {
		// NEXT34: wrapper/positional-host/host-value-
		// separator/synonym/code-load/daemon/redirect/
		// count/dot-plus/abbrev/env shape bound ko argv
		// se bahar le jaata hai -- refuse whole
		// (tool_budget_next34.go).
		return nil, 0, false
	}
	if argvNext33Trap(argv) {
		// NEXT33: suffix/negation/code-load-concat/
		// daemon/host-widening/abbrev round-4/env
		// code-load shape bound ko argv se bahar le
		// jaata hai -- refuse whole
		// (tool_budget_next33.go).
		return nil, 0, false
	}
	if argvNext32Trap(argv) {
		// NEXT32: abbrev round-3 / plural-suffix /
		// templates-list count / concurrency positional /
		// env-home / host-redirect / interpreter code
		// shape bound ko argv se bahar le jaata hai
		// -- refuse whole (tool_budget_next32.go).
		return nil, 0, false
	}
	if argvNext31Trap(argv) {
		// NEXT31: glob round-2 / single-shot widen /
		// synonym-code-load-count round-3-4 / abbrev
		// shape bound ko argv se bahar le jaata hai
		// -- refuse whole (tool_budget_next31.go).
		return nil, 0, false
	}
	if argvNext30Trap(argv) {
		// NEXT30: positional round-2 / bundle /
		// count-synonym-config round-3 / dig multi
		// shape bound ko argv se bahar le jaata hai
		// -- refuse whole (tool_budget_next30.go).
		return nil, 0, false
	}
	if argvNext29Trap(argv) {
		// NEXT29: count-multiplier / synonym-config
		// round-2 / positional-pin / argfile-bare shape
		// bound ko argv se bahar le jaata hai -- refuse
		// whole (tool_budget_next29.go evidence).
		return nil, 0, false
	}
	if argvNext19Trap(argv) {
		// NEXT19: invalid pin value / synonym pacing /
		// config-file / env-naam shape bound ko argv
		// se bahar le jaata hai -- refuse whole
		// (tool_budget_next19.go evidence).
		return nil, 0, false
	}
	if ratePacingAbbrevTrap(argv) {
		// NEXT17: --threa/--thr/--del/--rate-lim jaisa
		// abbreviation argparse/OptionParser asal flag
		// padhta hai, derivation exact naam hi dekhti
		// hai -- reservation under-count jhoothi hogi,
		// poora derivation refuse (named uncovered).
		return nil, 0, false
	}
	terminated := false
	for i, a := range argv {
		if a == "--" {
			// NEXT16B: terminator ke baad rate flag
			// positional hai (nuclei -- -rl 1 lease
			// nahi); URL token host ke liye phir bhi
			// gin-ta hai (over-reserve safe hai).
			terminated = true
			continue
		}
		name, val, hasVal := a, "", false
		if eq := strings.Index(a, "="); eq > 0 && strings.HasPrefix(a, "-") {
			name, val, hasVal = a[:eq], a[eq+1:], true
		}
		if rateFlagNames[name] && !terminated {
			// NEXT14: in tools ke paas asal rate flag hai
			// hi nahi (tool_budget_next14.go evidence) --
			// invented --rate-limit/-rl naam lease nahi
			// bana sakta, value bhi host nahi banti.
			if argvHasNoRateOrPacingTool(argv) {
				// NEXT15: wrapper prefix (python3
				// jwt_tool.py, wsl cewl) ke peeche
				// chhupa tool bhi wahi hai.
				continue
			}
			v := val
			if !hasVal && i+1 < len(argv) {
				v = argv[i+1]
			}
			if n, ok := parseRateFlagValue(v); ok && n > rate {
				// NEXT16B: duplicate rate flag ka max --
				// kaunsi occurrence tool lega per-tool
				// hai, under-reserve jhootha lease hai.
				rate = n
			}
			continue
		}
		if hostFlagNames[name] && !terminated {
			v := val
			if !hasVal && i+1 < len(argv) {
				v = argv[i+1]
			}
			if strings.Contains(v, "://") {
				addURL(v)
			} else {
				// Lease next6: comma-separated host
				// list (subzy --target a,b,c) -- har
				// host lease me alag reserve hota hai.
				for _, h := range strings.Split(v, ",") {
					addHost(strings.Split(strings.TrimSpace(h), ":")[0])
				}
			}
			continue
		}
		if strings.Contains(a, "://") {
			addURL(a)
		}
	}
	// nmap's target is a bare final argument with --max-rate; no URL
	// or host flag carries it.
	if tool == "nmap" && len(argv) > 1 {
		addHost(strings.Split(argv[len(argv)-1], ":")[0])
	}
	if rate <= 0 {
		// Gaps lane: pacing-bounded (delay/throttle/sleep/
		// Pause) ya single-shot argv bhi lease-derive hota
		// hai (tool_budget_pacing_gaps.go). Host ke liye
		// -connect value aur bare hostname token (sslscan/
		// whois/dig/ncat shapes) bhi gin-te hain; generic
		// bare token nahi -- tech.yaml jaisi file host ban
		// jayegi.
		for i, a := range argv {
			if a == "-connect" && i+1 < len(argv) {
				addHost(strings.Split(argv[i+1], ":")[0])
			}
		}
		switch tool {
		case "sslscan", "whois", "dig", "ncat":
			for _, a := range argv[1:] {
				if !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+") && !strings.HasPrefix(a, "@") {
					addHost(strings.Split(a, ":")[0])
				}
			}
		}
		// Lane L (25 Dec 2026): per-tool host flag shapes +
		// passive/local and few-shot bounded argv shapes
		// (tool_budget_laneL.go). Rate=1 reservation hai,
		// target-load accounting -- third-party qps claim nahi.
		laneLHostScan(tool, argv, addHost, addURL)
		if r, ok := pacingRateFromArgv(tool, argv); ok {
			rate = r
		} else if singleShotRate(tool, argv) {
			rate = 1
		} else if passiveLeaseRate(tool, argv, stdin) {
			rate = 1
		} else if succPassiveLeaseRate(tool, argv, stdin) {
			rate = 1
		} else if fewShotLeaseRate(tool, argv) {
			rate = 1
		} else if succFewShotLeaseRate(tool, argv) {
			rate = 1
		} else if nextLeaseFewShotRate(tool, argv) {
			// Next-lease lane: graphw00f detect-only bounded
			// sequential probe (tool_budget_nextlease.go).
			rate = 1
		} else if leaseNext2Rate(tool, argv) {
			// Lease next-tranche lane: getJS single-page,
			// cdncheck single-host passive, urlcrazy
			// no-resolve list, testssl header single-check,
			// subjack single-domain (tool_budget_lease2.go).
			rate = 1
		} else if leaseNext3Rate(tool, argv) {
			// Lease next3 lane: subzy single-target
			// re-check, jsubfinder single-URL, gowitness
			// scan single (tool_budget_lease3.go).
			rate = 1
		} else if leaseNext4Rate(tool, argv, stdin) {
			// Lease next4 lane: bounded-stdin sequential
			// per-line shapes (hakrawler/jsleak/gxss/
			// airixss/hakip2host, stdin bound derivation
			// ke andar) + sslyze --reneg single command
			// (tool_budget_lease4.go).
			rate = 1
		} else if r, ok := leaseNext5Rate(tool, argv, stdin); ok {
			// Lease next5 lane: zaproxy Network Rate
			// Limit config (rate = requestsPerSecond)
			// + gowitness bounded-stdin page loads
			// (tool_budget_lease5.go).
			rate = r
		} else if leaseNext6Rate(tool, argv) {
			// Lease next6 lane: argv-visible bounded
			// comma lists (subzy --target hosts,
			// jsubfinder -u URLs), bound <=20 inside
			// the derivation (tool_budget_lease6.go).
			rate = 1
		} else if leaseNext7Rate(tool, argv, stdin) {
			// Lease next7 lane: bounded-stdin list
			// shapes (shuffledns resolve, subjack,
			// SubOver /dev/stdin), nominal bound <=20
			// inside the derivation
			// (tool_budget_lease7.go).
			rate = 1
		} else if leaseNext117Rate(tool, argv, stdin) {
			// NEXT117: subjs bounded-stdin extraction
			// (-i /dev/stdin -c 1, <=20 line, lab
			// 1 fetch/URL; tool_budget_next117.go).
			rate = 1
		} else {
			return nil, 0, false
		}
	}
	if stdin != "" {
		// Next9: shuffledns brute stdin shabd label hain,
		// host nahi -- lease host -d domain hai
		// (laneLHostScan). Label ko host gin-na galat
		// reservation hota.
		wordlistStdin := false
		if tool == "shuffledns" {
			if m, mok := argvFlagValue(argv, "-mode"); mok && m == "bruteforce" {
				wordlistStdin = true
			}
		}
		if tool == "dnsrecon" {
			if m, mok := argvFlagValue(argv, "-t"); mok && m == "brt" {
				wordlistStdin = true
			}
		}
		lines := strings.Split(stdin, "\n")
		if len(lines) > 1000 {
			lines = lines[:1000]
		}
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" || wordlistStdin {
				continue
			}
			if strings.Contains(line, "://") {
				addURL(line)
			} else {
				addHost(strings.Split(line, ":")[0])
			}
		}
	}
	if len(hosts) == 0 || hostOverflow {
		return nil, 0, false
	}
	if rate > 5 {
		rate = 5
	}
	return hosts, rate, true
}

// RewriteArgvRate returns a copy of argv with every rate-flag
// value set to rate (the granted lease slice). Tools-run lane D
// (19 Dec 2026): exact leases starved tools whose argv rate was
// the full scope cap (arjun blocked after a 2m wait while other
// lanes held slices; every -rl 5 tool serialised behind the
// slowest lane). A partial grant is only honest if the tool's
// own rate flag is rewritten to the grant, so the aggregate
// cap still holds and the tool runs slower instead of not at
// all. Non-rate tokens are untouched; input is never mutated.
func RewriteArgvRate(argv []string, rate int) []string {
	out := append([]string{}, argv...)
	if rate < 1 {
		rate = 1
	}
	if argvNext110Trap(out) {
		// NEXT110: trap argv rewrite nahi hota.
		return out
	}
	if argvNext109Trap(out) {
		// NEXT109: trap argv rewrite nahi hota.
		return out
	}
	if argvNext108Trap(out) {
		// NEXT108: trap argv rewrite nahi hota.
		return out
	}
	if argvNext107Trap(out) {
		// NEXT107: trap argv rewrite nahi hota.
		return out
	}
	if argvNext106Trap(out) {
		// NEXT106: trap argv rewrite nahi hota.
		return out
	}
	if argvNext105Trap(out) {
		// NEXT105: trap argv rewrite nahi hota.
		return out
	}
	if argvNext104Trap(out) {
		// NEXT104: trap argv rewrite nahi hota.
		return out
	}
	if argvNext103Trap(out) {
		// NEXT103: trap argv rewrite nahi hota.
		return out
	}
	if argvNext102Trap(out) {
		// NEXT102: trap argv rewrite nahi hota.
		return out
	}
	if argvNext101Trap(out) {
		// NEXT101: trap argv rewrite nahi hota.
		return out
	}
	if argvNext100Trap(out) {
		// NEXT100: trap argv rewrite nahi hota.
		return out
	}
	if argvNext99Trap(out) {
		// NEXT99: trap argv rewrite nahi hota.
		return out
	}
	if argvNext98Trap(out) {
		// NEXT98: trap argv rewrite nahi hota.
		return out
	}
	if argvNext97Trap(out) {
		// NEXT97: trap argv rewrite nahi hota.
		return out
	}
	if argvNext96Trap(out) {
		// NEXT96: trap argv rewrite nahi hota.
		return out
	}
	if argvNext95Trap(out) {
		// NEXT95: trap argv rewrite nahi hota.
		return out
	}
	if argvNext94Trap(out) {
		// NEXT94: trap argv rewrite nahi hota.
		return out
	}
	if argvNext93Trap(out) {
		// NEXT93: trap argv rewrite nahi hota.
		return out
	}
	if argvNext92Trap(out) {
		// NEXT92: trap argv rewrite nahi hota.
		return out
	}
	if argvNext91Trap(out) {
		// NEXT91: trap argv rewrite nahi hota.
		return out
	}
	if argvNext90Trap(out) {
		// NEXT90: trap argv rewrite nahi hota.
		return out
	}
	if argvNext89Trap(out) {
		// NEXT89: trap argv rewrite nahi hota.
		return out
	}
	if argvNext88Trap(out) {
		// NEXT88: trap argv rewrite nahi hota.
		return out
	}
	if argvNext87Trap(out) {
		// NEXT87: trap argv rewrite nahi hota.
		return out
	}
	if argvNext86Trap(out) {
		// NEXT86: trap argv rewrite nahi hota.
		return out
	}
	if argvNext85Trap(out) {
		// NEXT85: trap argv rewrite nahi hota.
		return out
	}
	if argvNext84Trap(out) {
		// NEXT84: trap argv rewrite nahi hota.
		return out
	}
	if argvNext83Trap(out) {
		// NEXT83: trap argv rewrite nahi hota.
		return out
	}
	if argvNext82Trap(out) {
		// NEXT82: trap argv rewrite nahi hota.
		return out
	}
	if argvNext81Trap(out) {
		// NEXT81: trap argv rewrite nahi hota.
		return out
	}
	if argvNext80Trap(out) {
		// NEXT80: trap argv rewrite nahi hota.
		return out
	}
	if argvNext79Trap(out) {
		// NEXT79: trap argv rewrite nahi hota.
		return out
	}
	if argvNext78Trap(out) {
		// NEXT78: trap argv rewrite nahi hota.
		return out
	}
	if argvNext77Trap(out) {
		// NEXT77: trap argv rewrite nahi hota.
		return out
	}
	if argvNext76Trap(out) {
		// NEXT76: trap argv rewrite nahi hota.
		return out
	}
	if argvNext75Trap(out) {
		// NEXT75: trap argv rewrite nahi hota.
		return out
	}
	if argvNext74Trap(out) {
		// NEXT74: trap argv rewrite nahi hota.
		return out
	}
	if argvNext73Trap(out) {
		// NEXT73: trap argv rewrite nahi hota.
		return out
	}
	if argvNext72Trap(out) {
		// NEXT72: trap argv rewrite nahi hota.
		return out
	}
	if argvNext71Trap(out) {
		// NEXT71: trap argv rewrite nahi hota.
		return out
	}
	if argvNext70Trap(out) {
		// NEXT70: trap argv rewrite nahi hota.
		return out
	}
	if argvNext69Trap(out) {
		// NEXT69: trap argv rewrite nahi hota.
		return out
	}
	if argvNext68Trap(out) {
		// NEXT68: trap argv rewrite nahi hota.
		return out
	}
	if argvNext67Trap(out) {
		// NEXT67: trap argv rewrite nahi hota.
		return out
	}
	if argvNext66Trap(out) {
		// NEXT66: trap argv rewrite nahi hota.
		return out
	}
	if argvNext65Trap(out) {
		// NEXT65: trap argv rewrite nahi hota.
		return out
	}
	if argvNext64Trap(out) {
		// NEXT64: trap argv rewrite nahi hota.
		return out
	}
	if argvNext63Trap(out) {
		// NEXT63: trap argv rewrite nahi hota.
		return out
	}
	if argvNext62Trap(out) {
		// NEXT62: trap argv rewrite nahi hota.
		return out
	}
	if argvNext61Trap(out) {
		// NEXT61: trap argv rewrite nahi hota.
		return out
	}
	if argvNext60Trap(out) {
		// NEXT60: trap argv rewrite nahi hota.
		return out
	}
	if argvNext59Trap(out) {
		// NEXT59: trap argv rewrite nahi hota.
		return out
	}
	if argvNext58Trap(out) {
		// NEXT58: trap argv rewrite nahi hota.
		return out
	}
	if argvNext57Trap(out) {
		// NEXT57: trap argv rewrite nahi hota.
		return out
	}
	if argvNext56Trap(out) {
		// NEXT56: trap argv rewrite nahi hota.
		return out
	}
	if argvNext55Trap(out) {
		// NEXT55: trap argv rewrite nahi hota.
		return out
	}
	if argvNext54Trap(out) {
		// NEXT54: trap argv rewrite nahi hota.
		return out
	}
	if argvNext53Trap(out) {
		// NEXT53: trap argv rewrite nahi hota.
		return out
	}
	if argvNext52Trap(out) {
		// NEXT52: trap argv rewrite nahi hota.
		return out
	}
	if argvNext51Trap(out) {
		// NEXT51: trap argv rewrite nahi hota.
		return out
	}
	if argvNext50Trap(out) {
		// NEXT50: trap argv rewrite nahi hota.
		return out
	}
	if argvNext49Trap(out) {
		// NEXT49: trap argv rewrite nahi hota.
		return out
	}
	if argvNext48Trap(out) {
		// NEXT48: trap argv rewrite nahi hota.
		return out
	}
	if argvNext47Trap(out) {
		// NEXT47: trap argv rewrite nahi hota.
		return out
	}
	if argvNext46Trap(out) {
		// NEXT46: trap argv rewrite nahi hota.
		return out
	}
	if argvNext45Trap(out) {
		// NEXT45: trap argv rewrite nahi hota.
		return out
	}
	if argvNext44Trap(out) {
		// NEXT44: trap argv rewrite nahi hota.
		return out
	}
	if argvNext43Trap(out) {
		// NEXT43: trap argv rewrite nahi hota.
		return out
	}
	if argvNext42Trap(out) {
		// NEXT42: trap argv rewrite nahi hota.
		return out
	}
	if argvNext41Trap(out) {
		// NEXT41: trap argv rewrite nahi hota.
		return out
	}
	if argvNext40Trap(out) {
		// NEXT40: trap argv rewrite nahi hota.
		return out
	}
	if argvNext39Trap(out) {
		// NEXT39: trap argv rewrite nahi hota, partial
		// grant use outrun karega.
		return out
	}
	if argvNext38Trap(out) {
		// NEXT38: trap argv rewrite nahi hota, partial
		// grant use outrun karega.
		return out
	}
	if argvNext37Trap(out) {
		// NEXT37: trap argv rewrite nahi hota, partial
		// grant use outrun karega.
		return out
	}
	if argvNext36Trap(out) {
		// NEXT36: trap argv rewrite nahi hota, partial
		// grant use outrun karega.
		return out
	}
	if argvNext35Trap(out) {
		// NEXT35: trap argv rewrite nahi hota, partial
		// grant use outrun karega.
		return out
	}
	if argvNext34Trap(out) {
		// NEXT34: trap argv rewrite nahi hota, partial
		// grant use outrun karega.
		return out
	}
	if argvNext33Trap(out) {
		// NEXT33: trap argv rewrite nahi hota, partial
		// grant use outrun karega.
		return out
	}
	if argvNext32Trap(out) {
		// NEXT32: trap argv rewrite nahi hota, partial
		// grant use outrun karega.
		return out
	}
	if argvNext31Trap(out) {
		// NEXT31: trap argv rewrite nahi hota, partial
		// grant use outrun karega.
		return out
	}
	if argvNext30Trap(out) {
		// NEXT30: trap argv rewrite nahi hota, partial
		// grant use outrun karega.
		return out
	}
	if argvNext29Trap(out) {
		// NEXT29: trap argv rewrite nahi hota, partial
		// grant use outrun karega.
		return out
	}
	if argvNext19Trap(out) {
		// NEXT19: invalid pin / synonym / config argv
		// rewrite nahi hota, partial grant use outrun
		// karega ya invalid argv valid ban jayega.
		return out
	}
	if ratePacingAbbrevTrap(out) {
		// NEXT17: abbreviated rate/pacing/threads flag
		// rewrite nahi hota, partial grant use outrun
		// karega -- argv jaisa hai waisa (derivation
		// bhi refuse karti hai, ye dusri raksha hai).
		return out
	}
	// NEXT14: invented rate flag (tool ke paas asal flag
	// hai hi nahi) rewrite bhi nahi hota -- argv jaisa
	// hai waisa rehta hai, lease few-shot shape se aaya
	// hoga to wahi sach hai.
	noRateFlag := argvHasNoRateOrPacingTool(out)
	for i, a := range out {
		if a == "--" {
			break // NEXT16B: positional token rewrite nahi
		}
		name, val, hasVal := a, "", false
		if eq := strings.Index(a, "="); eq > 0 && strings.HasPrefix(a, "-") {
			name, val, hasVal = a[:eq], a[eq+1:], true
		}
		if !rateFlagNames[name] || noRateFlag {
			continue
		}
		cur := val
		if !hasVal && i+1 < len(out) {
			cur = out[i+1]
		}
		rendered := renderRateFlagValue(cur, rate)
		if hasVal {
			out[i] = name + "=" + rendered
		} else if i+1 < len(out) {
			out[i+1] = rendered
		}
	}
	// Pacing-bounded argv: partial grant par delay badhao,
	// warna tool grant se tez chalega (gaps lane).
	if len(out) > 0 {
		out = rewritePacingForGrant(ToolNameFromArgv0(out[0]), out, rate)
	}
	// Lease next5: zaproxy ratelimit requestsPerSecond
	// bhi grant par rewrite ho, warna partial grant
	// outrun hoga.
	out = rewriteZaproxyRateForGrant(out, rate)
	return out
}

// AcquireArgvLeaseFair is AcquireArgvLease with a partial grant:
// it reserves at least 1 req/sec (waiting bounded by wait) and
// returns the argv rewritten to the granted rate. Callers MUST
// exec the returned argv, not the original. No lease applies ->
// argv returned unchanged.
func AcquireArgvLeaseFair(argv []string, stdin string, wait time.Duration) (*SubprocessLease, []string, []string, error) {
	if gateErr := FlowExecutionGateArgv(argv); gateErr != nil {
		return nil, nil, argv, gateErr
	}
	if _, _, hookErr := InvokeFlowRunHook(FlowRunPhaseLease, flowToolFromArgv(argv), argv, stdin, nil, ""); hookErr != nil {
		return nil, nil, argv, hookErr
	}
	hosts, rate, ok := BudgetFromArgv(argv, stdin)
	if !ok {
		return nil, nil, argv, nil
	}
	if wait <= 0 {
		wait = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	// Partial grant: desired=rate, scope cap=rate (argv rate is
	// already clamped to the 5/s ceiling by BudgetFromArgv).
	lease, err := AcquireSubprocessRateArgv(ctx, hosts, rate)
	if err != nil {
		return nil, hosts, argv, fmt.Errorf("subprocess budget not reserved, tool not launched: %w", err)
	}
	return lease, hosts, RewriteArgvRate(argv, lease.Rate), nil
}

// AcquireArgvLease reserves the argv-derived budget exactly. It
// returns (nil, nil) when no lease applies. The wait is bounded:
// a lane that cannot reserve within the bound must skip with the
// returned reason, never run unleased past the aggregate cap.
func AcquireArgvLease(argv []string, stdin string, wait time.Duration) (*SubprocessLease, []string, error) {
	// Flow execution routing (lane B): under SHIKARI_ROUTING=flows
	// a tool whose seeded flows are all hard-gated (manual-only,
	// ungranted approve class, no session, missing key) is denied
	// here, before any budget work, so even a local argv with no
	// rate flag cannot slip past. Every caller of this choke
	// point journals the error as its skip and does not exec.
	// No plan installed (flag off) is a strict pass-through.
	if gateErr := FlowExecutionGateArgv(argv); gateErr != nil {
		return nil, nil, gateErr
	}
	// Flow execution hook (integration lane): under
	// SHIKARI_ROUTING=flows the root hook claims the tool's next
	// selected flow, builds its argv contract and denies a
	// dangerous/manual/unapproved runner argv before any budget
	// work. No hook / no routing context = pass-through.
	if _, _, hookErr := InvokeFlowRunHook(FlowRunPhaseLease, flowToolFromArgv(argv), argv, stdin, nil, ""); hookErr != nil {
		return nil, nil, hookErr
	}
	hosts, rate, ok := BudgetFromArgv(argv, stdin)
	if !ok {
		return nil, nil, nil
	}
	if wait <= 0 {
		wait = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	lease, err := AcquireSubprocessRateExact(ctx, hosts, rate)
	if err != nil {
		return nil, hosts, fmt.Errorf("subprocess budget not reserved, tool not launched: %w", err)
	}
	return lease, hosts, nil
}

// JournalToolRun writes the structured run record every tool run
// owes the session book / report: tool, redacted argv, exit,
// duration, stdout byte count and excerpts (suppressed for
// secret-bearing tools), and an honest status in Error when the
// run failed, timed out, was skipped, or produced no output.
// Empty output on exit 0 is DEGRADED, never silent success.
// Fail-open no-op when capture is off (RecordToolRun contract).
func JournalToolRun(tool string, argv []string, exit int, ms int64, stdout, stderr []byte, errStr string) {
	journalToolRun(tool, argv, exit, ms, stdout, stderr, errStr, nil, "", "")
}

// JournalToolRunTolerated journals a run whose non-zero exit the
// runner declares a RESULT, not a failure (grep-family exit 1 =
// no match; gitleaks exit 1 = leaks found; bxss/gxss/kiterunner/
// x8/airixss exit 1 = no findings). Before this the choke point
// journalled exit=1 with no error string and inferToolStatus
// read every such run as "failed" in the registry accounting -
// a findings run and a broken run were indistinguishable. The
// raw exit code is still recorded; only the status is done.
func JournalToolRunTolerated(tool string, argv []string, exit int, ms int64, stdout, stderr []byte, evidence string) {
	journalToolRun(tool, argv, exit, ms, stdout, stderr, "", nil, evidence, ToolStatusDone)
}

// JournalToolRunParsed is JournalToolRun for a runner that already
// knows how many output records it parsed and the scope context
// (target host / rate cap) in force. parsed=nil means the runner
// did not report a parse count; 0 is a real "ran, parsed nothing".
// A non-nil parsed >= 0 is proof the runner read its output
// channel (e.g. nuclei -silent -o <file>: stdout is empty by
// design, findings land in the file it then parses), so an
// exit-0 run with 0 stdout bytes records done, not
// degraded-empty. parsed=nil or negative is unproven: the
// degraded-empty label stays.
func JournalToolRunParsed(tool string, argv []string, exit int, ms int64, stdout, stderr []byte, errStr string, parsed *int, scopeContext string) {
	// Parsed proof + no error = done even when the tool exits
	// non-zero BY DESIGN on findings (gitleaks/trufflehog) or
	// writes findings to a file with empty stdout (gitleaks
	// --report-path, nuclei -o). Without this, a clean gitleaks
	// scan journalled degraded-empty and a leaks-found scan
	// journalled failed - both false in the 374 accounting.
	statusOverride := ""
	if errStr == "" && parsed != nil && *parsed >= 0 {
		statusOverride = ToolStatusDone
	}
	journalToolRun(tool, argv, exit, ms, stdout, stderr, errStr, parsed, scopeContext, statusOverride)
}

func journalToolRun(tool string, argv []string, exit int, ms int64, stdout, stderr []byte, errStr string, parsed *int, scopeContext string, statusOverride string) {
	if tool == "" && len(argv) > 0 {
		tool = ToolNameFromArgv0(argv[0])
	}
	// Proven-clean exception: parsed >= 0 means the runner read
	// and parsed its output channel (see JournalToolRunParsed),
	// so empty stdout is a clean scan, not degraded-empty.
	// Lane A channel truth: degraded requires EVERY channel
	// empty -- stdout AND stderr (a file/summary channel is
	// proven by the parsed count the runner reports). The old
	// stdout-only test labelled nextr4y (46,053B on stderr/file,
	// parsed fine) DEGRADED-EMPTY in the 19 Dec live run.
	// Hunt-next4: exit-0 jhootha-ran band. whatweb -a=1
	// "Error in processing commandline options" ke saath
	// exit 0 deta tha, cewl/sslscan galat port par
	// "Unable to connect"/"Could not open a connection"
	// ke saath exit 0 -- teeno registry me ran gine gaye,
	// asal scan 0. Parsed records hon to exempt (partial
	// multi-host run), warna failed by name.
	if errStr == "" && (parsed == nil || *parsed <= 0) {
		lowOut := strings.ToLower(string(stdout) + "\n" + string(stderr))
		for _, sig := range []string{
			"error in processing commandline options",
			"unknown command", "unknown flag",
			"unrecognized arguments", "invalid option",
			"invalid output format",
		} {
			if strings.Contains(lowOut, sig) {
				errStr = "failed: tool rejected its argv (" + sig + " in output, exit " +
					fmt.Sprint(exit) + ") -- not a scan"
				statusOverride = ""
				break
			}
		}
		if errStr == "" {
			for _, sig := range []string{
				"unable to connect", "could not open a connection",
			} {
				if strings.Contains(lowOut, sig) {
					errStr = "failed: target unreachable at the argv address (" + sig +
						" in output, exit " + fmt.Sprint(exit) + ") -- not a scan"
					statusOverride = ""
					break
				}
			}
		}
	}
	parsedN, parsedKnown := 0, false
	if parsed != nil {
		parsedN, parsedKnown = *parsed, true
	}
	// Lane Q: file channel asal ginno. whatweb --log-json=<file>
	// --quiet aur subjack -o <file> stdout/stderr 0 rakhte hain,
	// output file me hota hai - choke point fileBytes=0 hardcode
	// karke dono ko degraded-empty jhootha label karta tha
	// (0.148 whatweb summary parsed, phir bhi degraded).
	fileBytes := argvOutputFileBytes(argv)
	if errStr == "" && DegradedEmpty(exit, len(stdout), len(stderr), fileBytes, 0, parsedN, parsedKnown) {
		errStr = DegradedDetail(len(stdout), len(stderr), fileBytes, 0, parsedN)
	}
	// Integration (lane A x B): carry the journal status/reason
	// explicitly. Before this the status was inferred from
	// exit+error and every skip / degraded-empty run landed in
	// the registry as "failed".
	status := inferToolStatus(exit, errStr)
	if statusOverride != "" {
		status = statusOverride
	}
	// Tools-run lane D: a version/help probe is not a scan. It
	// used to journal done/degraded-empty and make the registry
	// call the tool "ran" (dalfox version+help, amass -version
	// with the enum never dispatched). Probe rows are skipped
	// with the reason named; the real scan row decides status.
	probe := isProbeArgv(argv)
	if probe {
		status = ToolStatusSkipped
		errStr = "version/help probe only -- not a scan, does not count as ran"
	}
	reason := ""
	if probe {
		reason = errStr
	} else if status != ToolStatusDone {
		reason = errStr
	} else if scopeContext != "" && parsed == nil {
		// Tolerated-exit evidence: why a non-zero exit is done.
		reason = scopeContext
	}
	outExcerpt, errExcerpt := string(stdout), string(stderr)
	suppressed := SensitiveToolOutputMode(tool, argv)
	if suppressed {
		outExcerpt = SecretProofExcerpt(tool, stdout)
		errExcerpt = SecretProofExcerpt(tool+" stderr", stderr)
		if reason == "" {
			reason = "output suppressed: secret-bearing tool, byte counts only"
		}
	}
	// Flow execution hook (integration lane): parse the real
	// stdout under the flow claimed at lease time and stamp
	// flow_id + decision_reason (argv contract + parse status)
	// on this row. Empty return leaves the legacy stamp queue
	// in RecordToolRun untouched; hook errors never fail
	// journaling.
	flowID, flowReason, _ := InvokeFlowRunHook(FlowRunPhaseJournal, tool, argv, "", stdout, errStr)
	if flowID != "" {
		ConsumeFlowStamp(tool, flowID)
	}
	RecordToolRun(ToolRun{
		Tool: tool, Module: "tools_" + tool, Argv: argv,
		FlowID: flowID, DecisionReason: flowReason,
		NoFlowStamp: isProbeArgv(argv),
		Status:      status, Reason: reason,
		ExitCode: exit, DurationMS: ms,
		StdoutExcerpt: outExcerpt, StderrExcerpt: errExcerpt,
		StdoutBytes: len(stdout), StderrBytes: len(stderr),
		ParsedCount: parsed, ScopeContext: scopeContext,
		OutputSuppressed: suppressed, Error: errStr,
	})
}

// RecordToolSkipClassified journals a decide-not-to-run decision
// with the status classified from the reason (missing binary /
// approve gate = blocked, linux-only / tech-irrelevant =
// not-applicable, otherwise skipped). Deduped in RecordToolRun,
// so choke point + summary writer reporting the same decision
// still produce exactly one journal record.
func RecordToolSkipClassified(tool, reason string) {
	RecordToolSkip(tool, "tools_"+tool, ClassifyToolSkip(reason), reason)
}

// ClassifyToolSkip maps a skip reason to a journal status.
func ClassifyToolSkip(reason string) string {
	low := strings.ToLower(reason)
	switch {
	case strings.Contains(low, "linux-only"), strings.Contains(low, "not-applicable"),
		strings.Contains(low, "no crawl bases"), strings.Contains(low, "no html pages"),
		strings.Contains(low, "no javascript"), strings.Contains(low, "no inventory urls"),
		strings.Contains(low, "no in-scope"), strings.Contains(low, "loopback"),
		strings.Contains(low, "no target host"), strings.Contains(low, "not an archive tool"),
		strings.Contains(low, "tech-irrelevant"), strings.Contains(low, "not a wordpress"),
		strings.Contains(low, "no wordpress"), strings.Contains(low, "not fingerprinted"),
		strings.Contains(low, "no joomla"), strings.Contains(low, "no iis fingerprint"),
		strings.Contains(low, "no non-static"),
		strings.Contains(low, "no param-bearing"), strings.Contains(low, "no get endpoints"),
		strings.Contains(low, "no nuclei templates"), strings.Contains(low, "no inventory"),
		strings.Contains(low, "no endpoints"), strings.Contains(low, "no urls"):
		return ToolStatusNotApplicable
	case strings.Contains(low, "not installed"), strings.Contains(low, "not on path"),
		strings.Contains(low, "binary not found"), strings.Contains(low, "not found"),
		strings.Contains(low, "missing"), strings.Contains(low, "approve"),
		strings.Contains(low, "budget not reserved"), strings.Contains(low, "gate"),
		strings.Contains(low, "needs --"), strings.Contains(low, "blocked:"):
		return ToolStatusBlocked
	default:
		return ToolStatusSkipped
	}
}

// isProbeArgv reports whether argv is a version/help probe.
func isProbeArgv(argv []string) bool {
	if len(argv) < 2 {
		return false
	}
	for i, tok := range argv[1:] {
		switch tok {
		case "-version", "--version", "--help":
			return true
		case "version", "help":
			// Subcommand position only: a later bare
			// "version"/"help" is a path/arg value.
			if i == 0 {
				return true
			}
		case "-h":
			// Hunt-next4: nikto `-h <host>` is the HOST
			// flag, not help -- the old rule journalled
			// every nikto scan "version/help probe only"
			// and the registry skipped it. -h is help
			// only when nothing (or another flag) follows.
			if i+2 >= len(argv) || strings.HasPrefix(argv[i+2], "-") {
				return true
			}
		}
	}
	return false
}

// ----------------------------------------------------------------
// Lane A (19 Dec 2026): output-channel contract, degraded
// judgement and skip-reason taxonomy. One truth for every
// choke point (discovery runToolCmd, DAG runTool, fingerprint
// manual runners, journal): a tool is degraded-empty only when
// its DECLARED channel delivered nothing at all.

// OutputChannel names where a tool's real output lands.
type OutputChannel string

const (
	ChannelStdout  OutputChannel = "stdout"
	ChannelFile    OutputChannel = "file"
	ChannelStderr  OutputChannel = "stderr"
	ChannelSummary OutputChannel = "summary"
)

// OutputContract declares a tool's output channel. FilePath is
// set for ChannelFile (the -o file the runner will parse);
// SummaryBytes is set by runners whose answer is a summary
// verdict (e.g. favirecon "hash not in DB" on stderr).
type OutputContract struct {
	Channel      OutputChannel
	FilePath     string
	SummaryBytes int
}

// DegradedEmpty reports whether an exit-0 run delivered
// nothing on any channel: stdout, stderr, declared file and
// summary all 0 bytes, and no parsed records. Parsed > 0 is
// NEVER degraded (the tool demonstrably produced records,
// whatever channel they came through). A non-zero exit is
// failed, never degraded. parsedKnown=false means the runner
// has not parsed yet (choke-point time): byte counts decide.
func DegradedEmpty(exit, stdoutBytes, stderrBytes, fileBytes, summaryBytes, parsed int, parsedKnown bool) bool {
	if exit != 0 {
		return false
	}
	if parsedKnown && parsed > 0 {
		return false
	}
	return stdoutBytes == 0 && stderrBytes == 0 && fileBytes == 0 && summaryBytes == 0
}

// DegradedDetail is the truthful one-line degraded wording:
// every channel's byte count, never a bare "0 stdout bytes"
// when another channel carried output.
func DegradedDetail(stdoutBytes, stderrBytes, fileBytes, summaryBytes, parsed int) string {
	return fmt.Sprintf("ran OK but 0 output bytes on every channel (stdout %dB, stderr %dB, file %dB, summary %dB, parsed %d) "+
		"(DEGRADED-EMPTY: not proof of a clean scan)", stdoutBytes, stderrBytes, fileBytes, summaryBytes, parsed)
}

// OutputDetail renders the channel byte counts for a tool_done
// note, so "0 stdout bytes, raw 46,053B, parsed 1" style truth
// replaces the old stdout-only claim.
func OutputDetail(stdoutBytes, stderrBytes, fileBytes, parsed int) string {
	return fmt.Sprintf("stdout %dB, stderr %dB, file %dB, parsed %d", stdoutBytes, stderrBytes, fileBytes, parsed)
}

// ClassifySkipReason maps a runner's free-text skip note to
// the Lane A reason taxonomy:
//
//	tool-missing-windows | tool-missing-wsl:<distro> |
//	approve-gated | scope | covered-by:<tool> |
//	not-applicable:tech-irrelevant | blocked:<detail>
//
// It NEVER returns "skipped" or "": a skip without a classifiable
// reason is blocked:unspecified-reason, which is itself a bug
// the report can grep for. The full note still travels beside
// the code (OutcomeReason), so no detail is lost.
func ClassifySkipReason(note string) string {
	low := strings.ToLower(strings.TrimSpace(note))
	if low == "" || low == "skipped" {
		return "blocked:unspecified-reason"
	}
	if i := strings.Index(low, "covered by "); i >= 0 {
		rest := strings.Fields(low[i+len("covered by "):])
		if len(rest) > 0 {
			return "covered-by:" + strings.Trim(rest[0], ".,;:()")
		}
		return "covered-by:unknown"
	}
	if strings.Contains(low, "approve") || strings.Contains(low, "approval") {
		return "approve-gated"
	}
	if strings.Contains(low, "out of scope") || strings.Contains(low, "outside scope") ||
		strings.Contains(low, "scope-blocked") || strings.Contains(low, "no in-scope") {
		return "scope"
	}
	// NEXT13 accounting audit: fingerprint-absent CMS/IIS
	// gates (wpscan/wpprobe/joomscan/shortscan) are
	// tech-irrelevant on this target, not blocked -- nothing
	// the user installs or approves makes them run here.
	// ClassifyToolSkip already journals them not-applicable
	// (wp rows) while this taxonomy minted blocked:<slug>,
	// so one row carried status=not-applicable under a
	// blocked: reason prefix and joomscan (no "no wordpress"
	// substring) journalled blocked outright. One sach:
	// not-applicable:tech-irrelevant in both layers.
	if strings.Contains(low, "not fingerprinted") ||
		strings.Contains(low, "tech-irrelevant") ||
		strings.Contains(low, "not a wordpress") ||
		strings.Contains(low, "no wordpress") ||
		strings.Contains(low, "no joomla") ||
		strings.Contains(low, "no iis fingerprint") {
		return "not-applicable:tech-irrelevant"
	}
	// Lane C (23 Dec 2026): an inconclusive WSL probe is NOT a
	// missing tool. It must classify as blocked-probe, never
	// tool-missing-wsl - the note itself says "NOT proven
	// missing", which the missing-keyword scan below would
	// otherwise misread as proof of absence.
	if strings.Contains(low, "could not be verified") ||
		strings.Contains(low, "not proven missing") ||
		strings.Contains(low, "presence not disproven") ||
		strings.Contains(low, "probe inconclusive") {
		return "blocked:wsl-probe-inconclusive:" + wslDistroFromNote(low)
	}
	missing := strings.Contains(low, "not installed") || strings.Contains(low, "not found") ||
		strings.Contains(low, "not on path") || strings.Contains(low, "missing") ||
		strings.Contains(low, "no such file")
	if strings.Contains(low, "wsl") && (missing || strings.Contains(low, "linux-only")) {
		return "tool-missing-wsl:" + wslDistroFromNote(low)
	}
	if strings.Contains(low, "linux-only") {
		return "tool-missing-wsl:unavailable"
	}
	if missing {
		return "tool-missing-" + runtime.GOOS // hunt-next4: Linux run pe windows label jhooth tha
	}
	if i := strings.Index(low, "blocked:"); i >= 0 {
		rest := strings.Fields(low[i+len("blocked:"):])
		if len(rest) > 0 {
			return "blocked:" + strings.Trim(rest[0], ".,;:()")
		}
		return "blocked:unspecified-reason"
	}
	for _, phrase := range []string{"no crawl bases", "no html pages", "no javascript",
		"no inventory", "no endpoints", "no urls", "no target", "no bases", "no input",
		"no eligible", "no candidates", "nothing to"} {
		if strings.Contains(low, phrase) {
			return "blocked:input-empty"
		}
	}
	if strings.Contains(low, "budget-exhausted") {
		return "blocked:budget-exhausted"
	}
	if strings.Contains(low, "budget") {
		return "blocked:budget"
	}
	if strings.Contains(low, "skip-reason-missing") {
		return "blocked:skip-reason-missing"
	}
	if strings.Contains(low, "key") && (strings.Contains(low, "missing") || strings.Contains(low, "empty") || strings.Contains(low, "not set")) {
		return "blocked:key-missing"
	}
	// Generic: keep the first words as the detail slug so the
	// reason is still specific and greppable, never "skipped".
	words := strings.Fields(low)
	slug := ""
	for _, w := range words {
		w = strings.Trim(w, ".,;:()[]")
		if w == "" || w == "skipped" {
			continue
		}
		if slug != "" {
			slug += "-"
		}
		slug += w
		if len(slug) >= 40 {
			break
		}
	}
	if slug == "" {
		return "blocked:unspecified-reason"
	}
	return "blocked:" + slug
}

// wslDistroFromNote extracts the distro from notes like
// "not installed in WSL distro kali-linux (install: ...)",
// "wsl -d kali-linux ..." or "WSL (kali-linux)".
func wslDistroFromNote(low string) string {
	for _, marker := range []string{"distro ", "-d ", "wsl ("} {
		if i := strings.Index(low, marker); i >= 0 {
			rest := strings.Fields(low[i+len(marker):])
			if len(rest) > 0 {
				if d := strings.Trim(rest[0], ".,;:()"); d != "" {
					return d
				}
			}
		}
	}
	return "unknown"
}

// OutcomeReason builds the reason string recorded beside a
// strategy outcome: for skipped, "<taxonomy>: <note>"; for
// error/degraded/productive/empty, the note itself. Redacted
// and capped at 200 chars. A skipped outcome with an empty or
// tautological note still gets blocked:unspecified-reason --
// the reason field is never "" and never bare "skipped" for a
// skip. For other outcomes an empty note stays "" (no reason
// needed when nothing went wrong).
func OutcomeReason(outcome, note string) string {
	note = strings.TrimSpace(Redact(note))
	if outcome == "skipped" {
		code := ClassifySkipReason(note)
		if note == "" || strings.EqualFold(note, "skipped") {
			return code
		}
		return capReasonText(code + ": " + note)
	}
	if note == "" {
		return ""
	}
	return capReasonText(note)
}

func capReasonText(r string) string {
	r = strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f {
			return ' '
		}
		return c
	}, r)
	runes := []rune(r)
	if len(runes) > 200 {
		r = string(runes[:200])
	}
	return strings.TrimSpace(r)
}

// ArgvOutputFiles lists output files named in argv
// (-o/-oJ/-oX/--output/--outputpath/--log-json=/--xml=/
// --jsonfile/--report-path=...). Input files (-i/-w/-l)
// kabhi nahi -- sirf declared output channel. "-" (stdout)
// aur directory outputs (sourcemapper -output <dir>) file
// nahi hain; caller stat karke decide karta hai.
// Hunt-next7: ek hi list journal, choke point aur bridge
// executor teeno ke liye -- pehle choke fileBytes=0
// hardcode karta tha aur executor Output sirf stdout tha,
// isliye whatweb 404B log-json / nmap -oX file / ferox -o
// json ke bawjud degraded-empty/no-records gine gaye.
func ArgvOutputFiles(argv []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(path string) {
		path = strings.TrimSpace(strings.Trim(path, "\"'"))
		if path == "" || path == "-" || seen[path] {
			return
		}
		// -j/-t style numeric values are counts, not files.
		if _, err := strconv.Atoi(path); err == nil {
			return
		}
		seen[path] = true
		out = append(out, path)
	}
	for i, a := range argv {
		switch a {
		case "-o", "-oJ", "-oX", "--output", "--outputpath", "--output-file", "--report-path", "--log-json", "-output", "--jsonfile", "--xml", "-j", "--json-output", "--file", "-out":
			if i+1 < len(argv) {
				v := argv[i+1]
				// NEXT131 syft: -o cyclonedx-json=<path>
				// (format=path); grype -o json is a format
				// name, not a file -- only =-bearing
				// values split, bare formats stat-fail
				// harmlessly downstream.
				if a == "-o" {
					if eq := strings.Index(v, "="); eq > 0 {
						v = v[eq+1:]
					}
				}
				add(v)
			}
		default:
			for _, pre := range []string{"--log-json=", "--output=", "--outputpath=", "--output-file=", "--report-path=", "--xml=", "--jsonfile=", "-o=", "-j=", "-out=", "--file="} {
				if strings.HasPrefix(a, pre) {
					add(strings.TrimPrefix(a, pre))
				}
			}
		}
	}
	return out
}

// ResolveArgvOutputFile stats one argv output path as-is,
// then relative to each dir (runDir / capture dir / cwd
// order caller deta hai). WSL /mnt/<drive>/ path Windows
// drive me translate hota hai. Returns the resolved path
// and size, or "" when no regular file exists there.
func ResolveArgvOutputFile(path string, dirs ...string) (string, int64) {
	if len(path) > 7 && strings.HasPrefix(path, "/mnt/") && path[6] == '/' {
		path = strings.ToUpper(path[5:6]) + ":\\" + strings.ReplaceAll(path[7:], "/", "\\")
	}
	if fi, err := os.Stat(path); err == nil && !fi.IsDir() {
		return path, fi.Size()
	}
	if !filepath.IsAbs(path) {
		for _, d := range dirs {
			if d == "" {
				continue
			}
			p := filepath.Join(d, path)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				return p, fi.Size()
			}
		}
	}
	return "", 0
}

// ArgvOutputFileBytes totals argv output-file bytes,
// resolving relative paths against dirs (capture dir
// hamesha aakhir me try hota hai).
func ArgvOutputFileBytes(argv []string, dirs ...string) int {
	total := 0
	for _, p := range ArgvOutputFiles(argv) {
		if _, n := ResolveArgvOutputFile(p, append(dirs, CaptureDir())...); n > 0 {
			total += int(n)
		}
	}
	return total
}

func argvOutputFileBytes(argv []string) int {
	return ArgvOutputFileBytes(argv)
}
