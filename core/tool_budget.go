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
		case "-o", "-oJ", "-oX", "--output", "--outputpath", "--output-file", "--report-path", "--log-json", "-output", "--jsonfile", "--xml", "-j", "--json-output":
			if i+1 < len(argv) {
				add(argv[i+1])
			}
		default:
			for _, pre := range []string{"--log-json=", "--output=", "--outputpath=", "--output-file=", "--report-path=", "--xml=", "--jsonfile=", "-o=", "-j="} {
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
