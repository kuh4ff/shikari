package tools

// Per-flow argv builder + budget derivation (lane D, 19 Dec 2026).
//
// Phase 4 of per-tool flow routing. Selection (flowrouting.go)
// decides WHICH flows may run; execution routing
// (core/flow_execution.go) withholds hard-gated launches. This
// file is the missing middle: given one selected flow and the
// concrete inputs a runner holds, derive the exact argv array
// and the request budget that argv must run under -- or return
// a named gap. It never executes anything and is inert unless
// a caller invokes it; routing mode is observe by default and
// no existing runner is rewired by this file alone.
//
// Ground truth for flags, in priority order:
//  1. Core builders below for the 16 tool-specific builder ids
//     seeded in Phase 0-1 (subfinder.passive ... hashcat.crack).
//     Their argv shapes mirror the flags_verified pipeline
//     invocations in pipelines.json where one exists.
//  2. The tool's pipeline invocation template (pipelines.json,
//     103 tools / 119 invocations) for family-builder flows
//     (recon.*, scan.*, offline.*) whose phase matches a
//     pipeline phase. flags_verified=false templates still
//     build, but the result Source names them unverified so a
//     runner can refuse or warn; they are counted separately.
//  3. Anything else is a named no-builder gap. A family id
//     alone never invents flags for a tool: wrong flags are
//     worse than an honest gap.
//
// Safety shape:
//   - argv is always []string, never a shell string. Shell
//     argv0, shell operator tokens, newlines/NUL and unresolved
//     {placeholders} are rejected by ValidateFlowArgv.
//   - Manual flows never build. Approve flows build only when
//     their exact class is in Approvals; payloads approval
//     never implies exploit/bruteforce/verify-secret.
//   - Rate flags in the template are REWRITTEN to the derived
//     lease rate and parallelism flags capped to the derived
//     parallelism, so a template carrying -rl 5 / -c 10 cannot
//     outrun a host cap of 2. Delay flags are raised to at
//     least 1000/rate ms. This is smoothing only: the global
//     per-host token bucket (core subprocess lease) remains
//     the aggregate enforcer, and there is no IP rotation.
//   - Scope is fail-closed: a network flow builds only when
//     ScopeHosts is non-empty and the target host is in scope
//     (exact or subdomain of a scope root). Offline flows are
//     exempt. {token} placeholders are a secret-input gap:
//     secrets travel via env/config, never argv built here.
//   - Dangerous flags are gate-checked in ValidateFlowArgv
//     even for argv a caller assembled elsewhere: os-shell /
//     os-pwn / file-write class always rejects; dump class
//     requires approve:exploit; credential-spray tools require
//     approve:bruteforce; offline crack requires
//     approve:offline-crack.

import (
	"fmt"
	"net/url"
	"shikari/core/multiflow"
	"sort"
	"strconv"
	"strings"
)

// FlowArgvInput is everything a runner may supply to build one
// flow's argv. Empty fields are honest absence: a builder that
// needs one returns a missing-input gap naming it, never a
// guessed default target, wordlist or template.
type FlowArgvInput struct {
	Target     string // bare domain/host (subfinder -d, naabu -host)
	BaseURL    string // https://host[:port]
	URL        string // one concrete URL (dalfox/sqlmap/arjun)
	Host       string // one hostname (interactsh server, hydra host)
	Domain     string // bare domain for tools that reject URLs
	InputFile  string // staged artifact / host list / template input
	OutputFile string // artifact this invocation writes
	OutputBase string // output base path (tool appends extension)
	Wordlist   string
	Template   string // nuclei template path/id
	Query      string
	Keyword    string
	Ports      string // comma list from naabu, e.g. "80,443"
	Service    string // hydra service, e.g. "ssh"
	UserList   string
	PassList   string
	HashFile   string
	HashMode   string
	AppsFile   string // webanalyze technologies.json definitions (resolved beside the binary by the runner)
	// ResolversFile is the operator DNS resolvers list
	// (puredns/shuffledns -r), deliberately separate from
	// InputFile: puredns resolve takes the host list AND
	// -r resolvers, and one placeholder for both made the
	// template unbuildable honestly (allrun successor
	// lane1, Lane M defect 1).
	ResolversFile string
	// Lease next6: argv-visible bounded lists. HostsCSV is a
	// comma-separated in-scope host list (subzy --target),
	// URLsCSV a comma-separated in-scope URL list
	// (jsubfinder -u stringSlice). The lease derivation
	// bounds both at <=20 items; a longer list refuses the
	// lease by name, never runs unleased.
	HostsCSV string
	URLsCSV  string
	// OASTServer is the operator's own interactsh/OAST
	// server host. Hunt-next7: interactsh.watch built
	// `-s <target host>` from in.Host, so the client tried
	// to register with the TARGET as its OAST server and
	// failed every run. The target is never the OAST
	// server; absent OAST config is a named missing-input.
	OASTServer string

	// ScopeHosts are the in-scope roots. Required for network
	// flows (fail-closed); ignored for offline flows.
	ScopeHosts []string
	// HostCapRate is the scope per-host cap in req/sec the
	// lease will enforce. <=0 means unknown and derives the
	// safest rate (1), never the fastest.
	HostCapRate int
	// Targets is how many hosts/URLs this run will touch and
	// UnitsPerTarget how many work units each target expands
	// to (templates, wordlist entries, ports, params). Their
	// product is the request estimate: templates alone are
	// not requests (the nuclei shard lesson, generalised).
	Targets        int
	UnitsPerTarget int
	// Approvals are the approve classes granted for this hunt,
	// exact tokens only (same contract as SelectOptions).
	Approvals map[string]bool
}

// DerivedFlowBudget is the lease-ready budget for one flow:
// the rate its argv rate flag must carry, the request ceiling,
// and how the numbers were derived. RequestsKnown=false is a
// named unbounded estimate, never a fabricated cap.
type DerivedFlowBudget struct {
	RatePerSec        int
	MaxRequests       int
	MaxTargets        int
	TimeoutS          int
	Parallelism       int
	Offline           bool
	EstimatedRequests int
	RequestsKnown     bool
	ShardCount        int // >1 when estimate exceeds the ceiling
	Reason            string
}

// FlowArgvResult is one built argv plus its provenance.
type FlowArgvResult struct {
	Tool           string
	FlowID         string
	Argv           []string
	StdinKind      string // "", hosts, urls, wordlist, bundle, ...
	Budget         DerivedFlowBudget
	Source         string // core-builder:<id> | pipeline:<phase>/<variant> flags_verified=<bool>
	FlagsVerified  bool
	DecisionReason string
}

// FlowArgvGap is the named reason a flow's argv did not build.
// Kind is countable: manual, approve-required, no-builder,
// missing-input, secret-input, scope, dangerous-flag.
type FlowArgvGap struct {
	Kind   string
	FlowID string
	Detail string
}

func (g *FlowArgvGap) Error() string {
	return "flow argv gap " + g.Kind + ": " + g.FlowID + " " + g.Detail
}

func gap(kind string, f ToolFlow, detail string) error {
	return &FlowArgvGap{Kind: kind, FlowID: f.ID, Detail: detail}
}

// clampFlowRate mirrors core.clampRate (1..5) without importing
// core (core must stay free of the tools import).
func clampFlowRate(rate int) int {
	if rate < 1 {
		return 1
	}
	if rate > 5 {
		return 5
	}
	return rate
}

// DeriveFlowBudget derives the lease-ready budget for one flow
// from its declared FlowBudget, the host cap, and the work
// size (targets x units-per-target). Rules, fail-closed:
//   - offline flows take no rate and no host lease;
//   - rate = min(host cap, rate-class cap, approve-class cap);
//     unknown rate class derives 1, unknown host cap derives 1;
//   - estimated requests = targets x units (never units alone);
//   - a declared MaxRequests is a ceiling: a larger estimate
//     shards (ShardCount) instead of silently overrunning;
//   - no declared ceiling + known estimate = estimate is the
//     ceiling; neither = RequestsKnown=false, named;
//   - parallelism never exceeds rate on network flows (a
//     parallelism above rate is a burst, not smoothing);
//   - timeout is declared, else derived from ceiling/rate,
//     else a named 300s safety cap.
func DeriveFlowBudget(f ToolFlow, hostCapRate, targets, unitsPerTarget int) DerivedFlowBudget {
	var reasons []string
	b := DerivedFlowBudget{ShardCount: 1}
	offline := f.Budget.Offline || f.Phase == "offline"
	b.Offline = offline

	if targets > 0 && unitsPerTarget > 0 {
		b.EstimatedRequests = targets * unitsPerTarget
		b.RequestsKnown = true
		reasons = append(reasons, fmt.Sprintf("estimate=%dx%d=%d", targets, unitsPerTarget, b.EstimatedRequests))
	}
	switch {
	case f.Budget.MaxRequests > 0:
		b.MaxRequests = f.Budget.MaxRequests
		b.RequestsKnown = true
		reasons = append(reasons, fmt.Sprintf("ceiling=declared:%d", b.MaxRequests))
		if b.EstimatedRequests > b.MaxRequests {
			b.ShardCount = (b.EstimatedRequests + b.MaxRequests - 1) / b.MaxRequests
			reasons = append(reasons, fmt.Sprintf("shard=%d (estimate exceeds ceiling; per-shard <= %d)", b.ShardCount, b.MaxRequests))
		}
	case b.EstimatedRequests > 0:
		b.MaxRequests = b.EstimatedRequests
		reasons = append(reasons, "ceiling=estimate")
	default:
		reasons = append(reasons, "requests=unbounded-named (no declared ceiling, no work size)")
	}
	if f.Budget.MaxTargets > 0 {
		b.MaxTargets = f.Budget.MaxTargets
		if targets > b.MaxTargets {
			shards := (targets + b.MaxTargets - 1) / b.MaxTargets
			if shards > b.ShardCount {
				b.ShardCount = shards
			}
			reasons = append(reasons, fmt.Sprintf("targets=%d exceeds max_targets=%d shard>=%d", targets, b.MaxTargets, shards))
		}
	} else if targets > 0 {
		b.MaxTargets = targets
	}

	if offline {
		b.RatePerSec = 0
		b.Parallelism = f.Budget.ParallelismCap
		if b.Parallelism <= 0 {
			b.Parallelism = 2
		}
		if b.Parallelism > 4 {
			b.Parallelism = 4
		}
		reasons = append(reasons, "offline: no host lease")
	} else {
		hostCap := hostCapRate
		if hostCap <= 0 {
			hostCap = 1
			reasons = append(reasons, "host-cap=unknown->1")
		}
		rate := clampFlowRate(hostCap)
		switch f.Budget.RateClass {
		case "", "active", "passive":
			// passive queries providers, not the target, but
			// its rate flag is still rewritten to the lease
			// rate so parallel passive lanes stay smoothed.
		case "credential", "bruteforce":
			if rate > 1 {
				rate = 1
			}
			reasons = append(reasons, "rate-class="+f.Budget.RateClass+"->1")
		default:
			rate = 1
			reasons = append(reasons, "rate-class=unknown:"+f.Budget.RateClass+"->1")
		}
		if strings.HasPrefix(f.Gate, "approve:") {
			class := strings.TrimPrefix(f.Gate, "approve:")
			capFor := map[string]int{
				"payloads": 2, "exploit": 1, "bruteforce": 1,
				"credential": 1, "verify-secret": 1, "replay": 1,
				"mail-send": 1, "cloud-write": 1, "capture": 1,
			}
			if c, ok := capFor[class]; ok && rate > c {
				rate = c
				reasons = append(reasons, "approve:"+class+" rate cap "+strconv.Itoa(c))
			}
		}
		b.RatePerSec = rate
		b.Parallelism = rate
		if f.Budget.ParallelismCap > 0 && f.Budget.ParallelismCap < b.Parallelism {
			b.Parallelism = f.Budget.ParallelismCap
		}
		if b.Parallelism < 1 {
			b.Parallelism = 1
		}
		reasons = append(reasons, fmt.Sprintf("rate=%d parallelism=%d", b.RatePerSec, b.Parallelism))
	}

	switch {
	case f.Budget.TimeoutS > 0:
		b.TimeoutS = f.Budget.TimeoutS
	case b.MaxRequests > 0 && b.RatePerSec > 0:
		b.TimeoutS = b.MaxRequests/b.RatePerSec + 60
		if b.TimeoutS < 60 {
			b.TimeoutS = 60
		}
		if b.TimeoutS > 1800 {
			b.TimeoutS = 1800
		}
		reasons = append(reasons, fmt.Sprintf("timeout=derived:%ds", b.TimeoutS))
	default:
		b.TimeoutS = 300
		reasons = append(reasons, "timeout=default-cap:300s")
	}
	b.Reason = strings.Join(reasons, ";")
	return b
}

// rateFlagNames mirrors core's lease derivation set: a rate
// flag value is the slice the lease must reserve in full.
var flowRateFlags = map[string]bool{
	"-rl": true, "-rate": true, "--rate": true,
	"--rate-limit": true, "-rate-limit": true,
	"--max-rate": true, "-max-rate": true,
}

// parallelismFlagsFor returns the flag names that carry a
// concurrency count for one tool. -t/-c are ambiguous across
// tools (nuclei -t is a template path), so they are only
// treated as parallelism for tools whose pipeline template
// proves that meaning.
func parallelismFlagsFor(tool string) map[string]bool {
	m := map[string]bool{
		"--threads": true, "-threads": true,
		"--concurrency": true, "-concurrency": true,
		"--worker": true, "--workers": true,
	}
	switch tool {
	case "httpx", "dnsx", "ffuf", "arjun", "xsstrike":
		m["-t"] = true
	case "katana", "naabu", "nuclei":
		m["-c"] = true
		m["-bs"] = true
	case "xnlinkfinder":
		// -p/--processes threads (v8.2 README, default 25);
		// template pins 1, clamp keeps it there.
		m["-p"] = true
	}
	return m
}

// parseDelayMs parses a --delay value into milliseconds: bare
// integer = ms (dalfox), or a Go-duration-shaped suffix ms/s/m
// (gobuster "400ms", "1s"). Anything else is not ok.
func parseDelayMs(cur string) (int, bool) {
	cur = strings.TrimSpace(cur)
	for _, suf := range []struct {
		s    string
		mult float64
	}{{"ms", 1}, {"s", 1000}, {"m", 60000}} {
		if strings.HasSuffix(cur, suf.s) {
			f, err := strconv.ParseFloat(strings.TrimSuffix(cur, suf.s), 64)
			if err != nil || f < 0 {
				return 0, false
			}
			return int(f * suf.mult), true
		}
	}
	n, err := strconv.Atoi(cur)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// rewriteRateAndParallelism forces template rate/parallelism/
// delay values inside the derived budget. It only ever lowers
// rate and parallelism and only ever raises delay.
func rewriteRateAndParallelism(tool string, argv []string, b DerivedFlowBudget) []string {
	out := append([]string(nil), argv...)
	par := parallelismFlagsFor(tool)
	for i, tok := range out {
		name, val, hasVal := tok, "", false
		if eq := strings.Index(tok, "="); eq > 0 && strings.HasPrefix(tok, "-") {
			name, val, hasVal = tok[:eq], tok[eq+1:], true
		}
		setVal := func(v string) {
			if hasVal {
				out[i] = name + "=" + v
			} else if i+1 < len(out) {
				out[i+1] = v
			}
		}
		cur := val
		if !hasVal && i+1 < len(out) {
			cur = out[i+1]
		}
		switch {
		case flowRateFlags[name] && b.RatePerSec > 0:
			// Successor Lane-2: schemathesis --rate-limit
			// carries a unit suffix (5/s, 300/m). Bare-int
			// rewrite turned 5/s into "2", invalid argv.
			// Clamp the numeric part, preserve the suffix;
			// a slower template value stays untouched.
			if n, suffix, ok := parseFlowRateValue(cur); !ok {
				setVal(strconv.Itoa(b.RatePerSec))
			} else if suffix == "/m" {
				if n > b.RatePerSec*60 {
					setVal(strconv.Itoa(b.RatePerSec*60) + suffix)
				}
			} else if n > b.RatePerSec {
				setVal(strconv.Itoa(b.RatePerSec) + suffix)
			}
		case par[name]:
			if n, err := strconv.Atoi(strings.TrimSpace(cur)); err == nil && n > b.Parallelism {
				setVal(strconv.Itoa(b.Parallelism))
			}
		case name == "--delay" && b.RatePerSec > 0:
			if tool == "sqlmap" || tool == "ghauri" || tool == "xsser" || tool == "commix" {
				// sqlmap/ghauri/xsser/commix --delay is seconds (float);
				// dalfox/gobuster ms. Unit galat = 500s delay bug
				// (gaps lane, 22 Dec 2026).
				want := 1.0 / float64(b.RatePerSec)
				if curF, err := strconv.ParseFloat(strings.TrimSpace(cur), 64); err != nil || curF < want {
					setVal(strconv.FormatFloat(want, 'f', 3, 64))
				}
			} else {
				// dalfox --delay is bare ms; gobuster --delay is a
				// Go duration ("400ms" template). The old Atoi-only
				// rewrite turned gobuster's 400ms into bare "200",
				// which gobuster rejects (parse error, lab 24 Dec
				// 2026). Parse the duration, keep a slower template
				// value, and emit each tool's own unit shape.
				want := (1000 + b.RatePerSec - 1) / b.RatePerSec
				curMs, ok := parseDelayMs(cur)
				if !ok || curMs < want {
					if tool == "gobuster" || tool == "kiterunner" {
						// kr --delay is a Go duration too
						// (Lane L): bare ms int invalid argv
						setVal(strconv.Itoa(want) + "ms")
					} else {
						setVal(strconv.Itoa(want))
					}
				}
			}
		}
	}
	return out
}

var shellArgv0 = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "cmd": true,
	"cmd.exe": true, "powershell": true, "powershell.exe": true,
	"pwsh": true,
}

var shellOperatorTokens = map[string]bool{
	";": true, "&&": true, "||": true, "|": true,
	">": true, ">>": true, "<": true, "`": true,
}

// alwaysDangerousFlags never build under any gate: they turn a
// detection flow into shell/file-write exploitation, which is
// outside every seeded flow's contract.
var alwaysDangerousFlags = map[string]bool{
	"--os-shell": true, "--os-pwn": true, "--os-cmd": true,
	"--file-write": true, "--file-dest": true, "--file-read": true,
	"--reg-add": true, "--reg-del": true,
}

var dumpFlags = map[string]bool{
	"--dump": true, "--dump-all": true, "--passwords": true,
	"--privileges": true, "--roles": true,
}

func hostInScope(host string, scopeHosts []string) bool {
	host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if host == "" {
		return false
	}
	for _, root := range scopeHosts {
		root = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(root, ".")))
		if root != "" && (host == root || strings.HasSuffix(host, "."+root)) {
			return true
		}
	}
	return false
}

func inputHost(in FlowArgvInput) string {
	for _, raw := range []string{in.URL, in.BaseURL} {
		if raw != "" {
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				return u.Hostname()
			}
		}
	}
	for _, raw := range []string{in.Host, in.Target, in.Domain} {
		if strings.TrimSpace(raw) != "" {
			return strings.Split(strings.TrimSpace(raw), ":")[0]
		}
	}
	return ""
}

// ValidateFlowArgv is the gate every built (or caller-assembled)
// argv must pass before a runner may exec it under a flow.
// It checks shape (array, no shell, no placeholder), gate
// class vs dangerous flags/tool, rate/parallelism inside the
// derived budget, and URL hosts inside scope (fail-closed:
// a URL host with empty scope rejects).
func ValidateFlowArgv(tool string, f ToolFlow, argv []string, b DerivedFlowBudget, approvals map[string]bool, scopeHosts []string) error {
	if len(argv) == 0 {
		return gap("dangerous-flag", f, "empty argv")
	}
	argv0 := strings.ToLower(argv[0])
	if i := strings.LastIndexAny(argv0, `/\`); i >= 0 {
		argv0 = argv0[i+1:]
	}
	argv0 = strings.TrimSuffix(argv0, ".exe")
	if shellArgv0[argv0] {
		return gap("dangerous-flag", f, "shell argv0 "+argv[0]+" (argv array only, never a shell string)")
	}
	if f.Gate == FlowGateManual {
		return gap("manual", f, "manual flow never builds argv: "+f.ManualReason)
	}
	if strings.HasPrefix(f.Gate, "approve:") {
		class := strings.TrimPrefix(f.Gate, "approve:")
		if !approvals[class] {
			return gap("approve-required", f, "approve:"+class+" not granted")
		}
	}
	// Tool-class gates hold even if the flow gate was mis-seeded.
	switch tool {
	case "hydra":
		if !approvals["bruteforce"] {
			return gap("approve-required", f, tool+" requires approve:bruteforce")
		}
	case "hashcat", "john":
		if !approvals["offline-crack"] {
			return gap("approve-required", f, tool+" requires approve:offline-crack")
		}
	}
	par := parallelismFlagsFor(tool)
	for i, tok := range argv {
		if strings.ContainsAny(tok, "\n\r\x00") {
			return gap("dangerous-flag", f, "argv token carries newline/NUL")
		}
		if shellOperatorTokens[tok] {
			return gap("dangerous-flag", f, "shell operator token "+strconv.Quote(tok))
		}
		// curl write-out format %{name} is tool syntax, not a
		// shikari placeholder (lane I1 curl.f3).
		tokNoCurlFmt := tok
		for {
			i := strings.Index(tokNoCurlFmt, "%{")
			if i < 0 {
				break
			}
			j := strings.Index(tokNoCurlFmt[i:], "}")
			if j < 0 {
				break
			}
			tokNoCurlFmt = tokNoCurlFmt[:i] + tokNoCurlFmt[i+j+1:]
		}
		if strings.Contains(tokNoCurlFmt, "{") && placeholderInTokenRe.MatchString(tokNoCurlFmt) {
			return gap("missing-input", f, "unresolved placeholder in "+strconv.Quote(tok))
		}
		name, val, hasVal := tok, "", false
		if eq := strings.Index(tok, "="); eq > 0 && strings.HasPrefix(tok, "-") {
			name, val, hasVal = tok[:eq], tok[eq+1:], true
		}
		cur := val
		if !hasVal && i+1 < len(argv) {
			cur = argv[i+1]
		}
		if alwaysDangerousFlags[name] {
			return gap("dangerous-flag", f, name+" never builds under a flow")
		}
		if dumpFlags[name] && !approvals["exploit"] {
			return gap("dangerous-flag", f, name+" requires approve:exploit")
		}
		if flowRateFlags[name] {
			n, suffix, ok := parseFlowRateValue(cur)
			if !ok {
				return gap("dangerous-flag", f, "rate flag "+name+" has non-positive value "+strconv.Quote(cur))
			}
			if b.Offline {
				return gap("dangerous-flag", f, "rate flag "+name+" on offline flow")
			}
			limit := b.RatePerSec
			if suffix == "/m" {
				limit = b.RatePerSec * 60
			}
			if n > limit {
				return gap("dangerous-flag", f, fmt.Sprintf("rate flag %s=%s exceeds derived lease rate %d/s", name, cur, b.RatePerSec))
			}
		}
		if par[name] {
			if n, err := strconv.Atoi(strings.TrimSpace(cur)); err == nil && n > b.Parallelism && !b.Offline {
				return gap("dangerous-flag", f, fmt.Sprintf("parallelism flag %s=%d exceeds derived parallelism %d", name, n, b.Parallelism))
			}
		}
		if strings.Contains(tok, "://") {
			if u, err := url.Parse(tok); err == nil && u.Hostname() != "" {
				if !hostInScope(u.Hostname(), scopeHosts) {
					return gap("scope", f, "url host "+u.Hostname()+" not in scope (fail-closed)")
				}
			}
		}
	}
	return nil
}

// coreArgvBuilders are the 16 tool-specific builder ids with a
// Go implementation. Family ids are deliberately absent: they
// resolve through pipeline templates or stay named gaps.
var coreArgvBuilders = map[string]bool{
	"subfinder.passive": true, "httpx.liveProbe": true,
	"dnsx.resolve": true, "naabu.portSweep": true,
	"nmap.serviceVersion": true, "katana.crawl": true,
	"ffuf.contentFuzz": true, "arjun.paramMine": true,
	"nuclei.shard": true, "dalfox.xssScan": true,
	"sqlmap.detect": true, "gitleaks.scan": true,
	"trufflehog.scan": true, "interactsh.watch": true,
	"hydra.spray": true, "hashcat.crack": true,
}

// HasCoreArgvBuilder reports whether a builder id has a Go
// implementation (vs pipeline-template or gap resolution).
func HasCoreArgvBuilder(id string) bool { return coreArgvBuilders[id] }

func need(f ToolFlow, name, val string) error {
	if strings.TrimSpace(val) == "" {
		return gap("missing-input", f, "needs "+name)
	}
	return nil
}

// buildCoreArgv builds argv for a core builder id. Shapes
// mirror the flags_verified pipeline invocations; flow-variant
// differences come from the flow id suffix, never free text.
func buildCoreArgv(tool string, f ToolFlow, in FlowArgvInput, b DerivedFlowBudget) ([]string, string, error) {
	rate := strconv.Itoa(b.RatePerSec)
	par := strconv.Itoa(b.Parallelism)
	suffix := strings.TrimPrefix(f.ID, tool+".")
	switch f.ArgvBuilder {
	case "subfinder.passive":
		if err := need(f, "target", in.Target); err != nil {
			return nil, "", err
		}
		argv := []string{"subfinder", "-d", in.Target, "-silent", "-json", "-rl", rate, "-timeout", "15", "-max-time", "3", "-duc"}
		if strings.Contains(suffix, "all-sources") {
			argv = append(argv, "-all")
		}
		return argv, "", nil
	case "dnsx.resolve":
		return []string{"dnsx", "-silent", "-json", "-cname", "-a", "-aaaa", "-rl", rate, "-t", par, "-duc", "-omit-raw", "-retry", "1", "-timeout", "3s"}, "hosts", nil
	case "httpx.liveProbe":
		return []string{"httpx", "-silent", "-json", "-td", "-title", "-rl", rate, "-t", par, "-duc", "-timeout", "10", "-retries", "1"}, "hosts", nil
	case "naabu.portSweep":
		if err := need(f, "target", in.Target); err != nil {
			return nil, "", err
		}
		argv := []string{"naabu", "-host", in.Target}
		// Variant farq by exact suffix (multiflow lane): each
		// seeded variant builds its own argv, never one shape.
		switch suffix {
		case "full-ports":
			argv = append(argv, "-p", "-")
		case "f2-cdn-narrowed":
			argv = append(argv, "-p", "80,443,8080,8443")
		case "f4-targeted-verify":
			if err := need(f, "ports (targeted verify set)", in.Ports); err != nil {
				return nil, "", err
			}
			argv = append(argv, "-p", in.Ports)
		case "f5-udp":
			argv = append(argv, "-top-ports", "100", "-sU")
		default: // top100-sweep and any future sweep suffix
			if in.Ports != "" {
				argv = append(argv, "-p", in.Ports)
			} else {
				argv = append(argv, "-top-ports", "100")
			}
		}
		argv = append(argv, "-rate", rate, "-c", par, "-silent", "-json", "-duc", "-Pn", "-verify", "-retries", "1", "-timeout", "2s")
		return argv, "", nil
	case "nmap.serviceVersion":
		if err := need(f, "target", in.Target); err != nil {
			return nil, "", err
		}
		out := in.OutputFile
		if out == "" {
			out = "-"
		}
		// Variant farq by exact suffix (multiflow lane, audit
		// RC-3): exact/top-ports/udp/scripted/os each build a
		// distinct argv. Scripted takes a service NAME and the
		// script set comes from the registered allowlist only.
		argv := []string{"nmap", "--unprivileged", "-Pn", "-sV", "--version-light", "-oX", out, "--max-rate", rate}
		switch suffix {
		case "f2-top-ports-fallback":
			// naabu absent: no open set exists yet.
			argv = append(argv, "--top-ports", "100")
		case "udp-service":
			argv = append(argv, "-sU", "--top-ports", "20")
		case "scripted-service":
			if err := need(f, "ports (naabu-open list; -Pn exact-port discipline)", in.Ports); err != nil {
				return nil, "", err
			}
			scripts := multiflow.ScriptSetFor(in.Service)
			if scripts == "" {
				return nil, "", gap("missing-input", f, "needs identified service with allowlisted NSE scripts (named scripts only, never a default script set)")
			}
			argv = append(argv, "-p", in.Ports, "--script", scripts)
		case "f5-os-guess":
			if err := need(f, "ports (naabu-open list; -Pn exact-port discipline)", in.Ports); err != nil {
				return nil, "", err
			}
			argv = []string{"nmap", "-Pn", "-O", "-oX", out, "--max-rate", rate, "-p", in.Ports}
		default: // exact-port-version
			if err := need(f, "ports (naabu-open list; -Pn exact-port discipline)", in.Ports); err != nil {
				return nil, "", err
			}
			argv = append(argv, "-p", in.Ports)
		}
		argv = append(argv, in.Target)
		return argv, "", nil
	case "katana.crawl":
		base := in.BaseURL
		if base == "" {
			base = in.URL
		}
		if err := need(f, "base_url", base); err != nil {
			return nil, "", err
		}
		argv := []string{"katana", "-u", base, "-jsonl", "-silent", "-d", "3", "-jc", "-rl", rate, "-c", par, "-p", "1", "-duc", "-timeout", "5", "-retry", "0", "-fs", "fqdn", "-or", "-ob", "-mdp", "500"}
		if strings.Contains(suffix, "headless") {
			argv = append(argv, "-headless")
		}
		return argv, "", nil
	case "ffuf.contentFuzz":
		base := in.BaseURL
		if base == "" {
			base = in.URL
		}
		if err := need(f, "base_url", base); err != nil {
			return nil, "", err
		}
		if err := need(f, "wordlist", in.Wordlist); err != nil {
			return nil, "", err
		}
		u := base
		if !strings.Contains(u, "FUZZ") {
			u = strings.TrimSuffix(u, "/") + "/FUZZ"
		}
		// Next10 lab root cause: param-fuzz par -ac echo
		// endpoint (har value 200, length echo) ki calibration
		// se sab match filter kar deta tha -- 0 output,
		// degraded-empty. Content fuzz par -ac soft-404 FP
		// rokta hai, wahan rehta hai. -s -json NDJSON deta
		// hai (bare-word -s output parser URL-only tha,
		// parsed 0); parseFfufJSON NDJSON padhta hai.
		argv := []string{"ffuf", "-u", u, "-w", in.Wordlist, "-mc", "200,301,302,403", "-s", "-json", "-rate", rate, "-t", par}
		if suffix != "param-fuzz" {
			argv = append(argv, "-ac")
		}
		// NEXT21 stall fix: -noninteractive (no stdin console
		// wait class) + -maxtime inside the flow budget so a
		// long silent run stops itself with findings instead
		// of a watchdog stall-kill at 0 bytes.
		maxtime := b.TimeoutS
		if maxtime <= 0 {
			maxtime = 300
		}
		return append(argv, "-timeout", "5", "-noninteractive", "-maxtime", strconv.Itoa(maxtime)), "", nil
	case "arjun.paramMine":
		if err := need(f, "output_file", in.OutputFile); err != nil {
			return nil, "", err
		}
		if in.URL != "" {
			return []string{"arjun", "-u", in.URL, "-oJ", in.OutputFile, "-t", par, "--rate-limit", rate, "-T", "10", "--disable-redirects"}, "", nil
		}
		if err := need(f, "url or input_file", in.InputFile); err != nil {
			return nil, "", err
		}
		return []string{"arjun", "-i", in.InputFile, "-oJ", in.OutputFile, "-t", par, "--rate-limit", rate, "-T", "10", "--disable-redirects"}, "", nil
	case "nuclei.shard":
		if err := need(f, "template", in.Template); err != nil {
			return nil, "", err
		}
		argv := []string{"nuclei", "-t", in.Template}
		if in.InputFile != "" {
			argv = append(argv, "-l", in.InputFile)
		} else if in.URL != "" {
			argv = append(argv, "-u", in.URL)
		} else {
			return nil, "", gap("missing-input", f, "needs input_file (host list) or url")
		}
		argv = append(argv, "-jsonl", "-silent", "-nc", "-disable-update-check", "-no-interactsh", "-timeout", "10", "-rate-limit", rate, "-c", par, "-bs", par, "-or", "-ot", "-retries", "0", "-ept", "headless,code,javascript,file")
		if in.OutputFile != "" {
			argv = append(argv, "-o", in.OutputFile)
		}
		if f.Gate == FlowGateAuto {
			// Auto shards exclude intrusive classes; the
			// approve:payloads DAST shard is the only one
			// allowed to keep fuzz templates, at rate<=2.
			argv = append(argv, "-etags", "intrusive,dos,fuzz,bruteforce,default-login")
		}
		return argv, "", nil
	case "dalfox.xssScan":
		if err := need(f, "url", in.URL); err != nil {
			return nil, "", err
		}
		delay := (1000 + b.RatePerSec - 1) / b.RatePerSec
		return []string{"dalfox", "url", in.URL, "--format", "json", "--no-color", "--timeout", "10", "--skip-headless", "--skip-mining-all", "--skip-bav", "--worker", par, "--delay", strconv.Itoa(delay), "--limit-result", "1"}, "", nil
	case "sqlmap.detect":
		if err := need(f, "url", in.URL); err != nil {
			return nil, "", err
		}
		// Detection only: technique/level/risk discipline from
		// the verified pipeline argv; dump/os flags are
		// rejected by ValidateFlowArgv under every gate this
		// builder serves.
		delay := strconv.FormatFloat(1.0/float64(b.RatePerSec), 'f', 3, 64)
		return []string{"sqlmap", "-u", in.URL, "--batch", "--flush-session", "--technique=BEUTQ", "--level=1", "--risk=1", "--threads=" + par, "--delay=" + delay}, "", nil
	case "gitleaks.scan":
		if err := need(f, "output_file", in.OutputFile); err != nil {
			return nil, "", err
		}
		if strings.Contains(suffix, "stdin") {
			return []string{"gitleaks", "stdin", "--redact", "--report-format", "json", "--report-path", in.OutputFile}, "bundle", nil
		}
		if err := need(f, "input_file (staged dir/repo)", in.InputFile); err != nil {
			return nil, "", err
		}
		verb := "dir"
		if strings.Contains(suffix, "git") {
			verb = "git"
		}
		return []string{"gitleaks", verb, in.InputFile, "--redact", "--report-format", "json", "--report-path", in.OutputFile}, "", nil
	case "trufflehog.scan":
		if err := need(f, "input_file (staged dir)", in.InputFile); err != nil {
			return nil, "", err
		}
		argv := []string{"trufflehog", "filesystem", "--json", "--no-update", "--concurrency=" + par}
		if f.Gate == FlowGateAuto {
			argv = append(argv, "--no-verification")
		}
		// approve:verify-secret flows omit --no-verification;
		// the gate check in BuildFlowArgv already required
		// that exact approval before reaching here.
		argv = append(argv, in.InputFile)
		return argv, "", nil
	case "interactsh.watch":
		if err := need(f, "oast_server (own OAST/interactsh server; target host is never the OAST server)", in.OASTServer); err != nil {
			return nil, "", err
		}
		argv := []string{"interactsh-client", "-s", in.OASTServer, "-n", "1", "-json", "-pi", "5", "-duc", "-auth=false"}
		if in.OutputFile != "" {
			argv = append(argv, "-o", in.OutputFile)
		}
		return argv, "", nil
	case "hydra.spray":
		for _, req := range []struct{ name, val string }{
			{"host", in.Host}, {"service", in.Service},
			{"user_list", in.UserList}, {"pass_list", in.PassList},
		} {
			if err := need(f, req.name, req.val); err != nil {
				return nil, "", err
			}
		}
		// -W 1: wait 1s between connections a task performs
		// (hydra man) -- pacing-bounded argv, lease derives
		// rate=1 (Lane L). Gate approve:bruteforce unchanged.
		argv := []string{"hydra", "-L", in.UserList, "-P", in.PassList, "-t", "1", "-W", "1", "-f"}
		if in.OutputFile != "" {
			argv = append(argv, "-o", in.OutputFile)
		}
		argv = append(argv, in.Service+"://"+in.Host)
		return argv, "", nil
	case "hashcat.crack":
		for _, req := range []struct{ name, val string }{
			{"hash_mode", in.HashMode}, {"hash_file", in.HashFile},
			{"wordlist", in.Wordlist},
		} {
			if err := need(f, req.name, req.val); err != nil {
				return nil, "", err
			}
		}
		argv := []string{"hashcat", "-m", in.HashMode, "-a", "0", in.HashFile, in.Wordlist}
		if in.OutputFile != "" {
			argv = append(argv, "--potfile-path", in.OutputFile)
		}
		return argv, "", nil
	}
	return nil, "", gap("no-builder", f, "builder "+f.ArgvBuilder+" has no core implementation")
}

// laneF1NoPipelineArgv builds argv for the six tools lane E1
// found with seed flows but no pipelines.json invocation
// (censys/shodan/cvemap installed-win, cewl/exploitdb/openssl
// WSL/manual-named). Flags are help-verified 20 Dec 2026 on the
// laptop binaries (censys search --help: query + --fields +
// --per-page, NO --format json in this version -- lane E1's
// proposed --format was wrong and is not used; shodan search
// --help: --fields/--limit; cvemap -h: -p/-silent/-json/-l/-duc;
// cewl/exploitdb/openssl shapes are the existing signal-runner
// shapes named in pipelines.json non_web_excluded reasons).
// Building argv is not running: key-gated flows (censys/shodan/
// cvemap seed keys) stay named-blocked at selection until the
// key exists, and WSL tools stay missing-wsl until probed.
func laneF1NoPipelineArgv(tool string, f ToolFlow, in FlowArgvInput) ([]string, string, bool, error) {
	switch tool {
	case "censys":
		q := in.Query
		if q == "" && in.Target != "" {
			q = "services.tls.certificates.leaf_data.subject.common_name: " + in.Target
		}
		if err := need(f, "query or target (CENSYS_API_ID/SECRET key named-blocked at selection)", q); err != nil {
			return nil, "", true, err
		}
		return []string{"censys", "search", q, "--per-page", "20"}, "", true, nil
	case "shodan":
		q := in.Query
		if q == "" && in.Target != "" {
			q = "ssl.cert.subject.cn:" + in.Target
		}
		if err := need(f, "query or target (SHODAN_API_KEY named-blocked at selection)", q); err != nil {
			return nil, "", true, err
		}
		return []string{"shodan", "search", "--fields", "ip_str,port,org,hostnames", "--limit", "20", q}, "", true, nil
	case "cewl":
		base := in.BaseURL
		if base == "" {
			base = in.URL
		}
		if err := need(f, "base_url (WSL tier-1 pack tool; missing-wsl until probed)", base); err != nil {
			return nil, "", true, err
		}
		if err := need(f, "output_file", in.OutputFile); err != nil {
			return nil, "", true, err
		}
		return []string{"cewl", "-d", "2", "-m", "5", "--lowercase", "-w", in.OutputFile, base}, "", true, nil
	case "exploitdb":
		kw := in.Keyword
		if kw == "" {
			kw = in.Query
		}
		if err := need(f, "keyword/product (offline DB; WSL/manual until probed)", kw); err != nil {
			return nil, "", true, err
		}
		return []string{"searchsploit", "--json", kw}, "", true, nil
	case "openssl":
		host := in.Host
		if host == "" {
			host = in.Target
		}
		if err := need(f, "host (fallback TLS probe; WSL/manual until probed)", host); err != nil {
			return nil, "", true, err
		}
		return []string{"openssl", "s_client", "-connect", host + ":443", "-servername", host, "-verify_hostname", host, "-showcerts"}, "", true, nil
	}
	return nil, "", false, nil
}

// placeholderVars maps pipeline {placeholder} tokens to input
// fields. {token} is deliberately absent: secret-input gap.
func placeholderVars(in FlowArgvInput) map[string]string {
	return map[string]string{
		"{target}": in.Target, "{base_url}": in.BaseURL,
		"{url}": in.URL, "{host}": in.Host, "{domain}": in.Domain,
		"{input_file}": in.InputFile, "{output_file}": in.OutputFile,
		"{output_base}": in.OutputBase, "{wordlist}": in.Wordlist,
		"{template}": in.Template, "{query}": in.Query,
		"{keyword}": in.Keyword, "{apps_file}": in.AppsFile,
		"{resolvers_file}": in.ResolversFile,
		"{hosts_csv}":      in.HostsCSV, "{urls_csv}": in.URLsCSV,
		"{oast_server}": in.OASTServer,
	}
}

// buildPipelineArgv resolves the tool's pipeline invocation for
// the flow phase (default variant preferred). Lane E phase
// fallback: 32 seeded flows carried a phase label (discover /
// hunt / offline) different from the phase pipelines.json files
// the tool's one real invocation under -- a label mismatch, not
// a missing template. The fallback builds ONLY when the choice
// is unambiguous: the tool has exactly one invocation, or one
// invocation's variant name is a token of the flow id suffix
// (jsluice urls/secrets). Ambiguous variant sets (gf pattern
// classes, unfurl format/keys/paths) stay named no-builder
// gaps: picking a variant the flow did not name would invent
// argv. The source string labels every fallback build.
// Returns a no-builder gap naming why when no template applies.
func buildPipelineArgv(tool string, f ToolFlow, in FlowArgvInput) ([]string, string, string, bool, error) {
	phase := f.Phase
	pipes, err := LoadPipelines()
	if err != nil {
		return nil, "", "", false, gap("no-builder", f, "pipelines unavailable: "+err.Error())
	}
	pipe, ok := pipes.PipelineFor(tool)
	if !ok {
		if phase != PhaseDiscover && phase != PhaseHunt && phase != PhaseValidate {
			return nil, "", "", false, gap("no-builder", f, "phase "+phase+" has no pipeline template and builder "+f.ArgvBuilder+" is family-only")
		}
		return nil, "", "", false, gap("no-builder", f, "tool "+tool+" has no pipeline entry and builder "+f.ArgvBuilder+" is family-only")
	}
	var chosen *PipelineInvocation
	fallback := false
	// Lease next-tranche lane: same-phase variant-token
	// precedence. Flow apne suffix me variant naam leta hai
	// (urlcrazy f2-...-list -> list, testssl f3-header ->
	// header, subjack f2-fingerprint -> fingerprint) to
	// wahi invocation banti hai, default nahi -- warna har
	// flow ek hi argv chalata aur title jhootha rehta.
	// Exactly-one match hi chalta hai; ambiguous (2+ token
	// match) ya koi match nahi to purana default rule.
	{
		suffix := strings.TrimPrefix(f.ID, tool+".")
		tokens := map[string]bool{}
		for _, tok := range strings.FieldsFunc(suffix, func(r rune) bool {
			return r == '-' || r == '_' || r == '.'
		}) {
			tokens[tok] = true
		}
		var match *PipelineInvocation
		matches := 0
		for i := range pipe.Invocations {
			inv := &pipe.Invocations[i]
			if inv.Phase != phase || inv.Variant == "" ||
				inv.Variant == "default" {
				continue
			}
			if tokens[inv.Variant] {
				match = inv
				matches++
			}
		}
		if matches == 1 {
			chosen = match
		}
	}
	if chosen == nil {
		for i := range pipe.Invocations {
			inv := &pipe.Invocations[i]
			if inv.Phase != phase {
				continue
			}
			if inv.Variant == "default" {
				chosen = inv
				break
			}
			if chosen == nil {
				chosen = inv
			}
		}
	}
	if chosen == nil {
		// Unambiguous phase fallback (see header). Variant-token
		// match first: exactly one invocation whose variant is a
		// whole token of the flow suffix (f1-urls-mode -> urls).
		suffix := strings.TrimPrefix(f.ID, tool+".")
		tokens := map[string]bool{}
		for _, tok := range strings.FieldsFunc(suffix, func(r rune) bool {
			return r == '-' || r == '_' || r == '.'
		}) {
			tokens[tok] = true
		}
		var variantMatch *PipelineInvocation
		variantMatches := 0
		for i := range pipe.Invocations {
			inv := &pipe.Invocations[i]
			// Variant name, or the invocation's leading subcommand
			// word when the variant is filed as "default"
			// (jsluice default = argv "urls ...", flow f1-urls-mode).
			name := inv.Variant
			if (name == "" || name == "default") && len(inv.Argv) > 0 &&
				!strings.HasPrefix(inv.Argv[0], "-") && !strings.Contains(inv.Argv[0], "{") {
				name = inv.Argv[0]
			}
			if name != "" && name != "default" && tokens[name] {
				variantMatch = inv
				variantMatches++
			}
		}
		// Lease next-tranche: ek hi default invocation ho
		// to phase fallback unambiguous hai (testssl hunt
		// flows, discover default + header variant) --
		// variant flow apna naam leta hai, baaki default.
		var defaultInv *PipelineInvocation
		defaults := 0
		for i := range pipe.Invocations {
			if pipe.Invocations[i].Variant == "default" {
				defaultInv = &pipe.Invocations[i]
				defaults++
			}
		}
		switch {
		case variantMatches == 1:
			chosen, fallback = variantMatch, true
		case len(pipe.Invocations) == 1:
			chosen, fallback = &pipe.Invocations[0], true
		case defaults == 1:
			chosen, fallback = defaultInv, true
		default:
			return nil, "", "", false, gap("no-builder", f, "tool "+tool+" has no "+phase+" pipeline invocation and phase fallback is ambiguous ("+strconv.Itoa(len(pipe.Invocations))+" variants, flow names none)")
		}
	}
	vars := placeholderVars(in)
	argv := []string{pipe.Binary}
	if argv[0] == "" {
		argv[0] = tool
	}
	for _, tok := range chosen.Argv {
		resolved := tok
		for _, ph := range placeholdersIn(tok) {
			if ph == "{token}" {
				return nil, "", "", false, gap("secret-input", f, "pipeline template needs {token}; secrets travel via env/config, never argv")
			}
			v, ok := vars[ph]
			if !ok || strings.TrimSpace(v) == "" {
				return nil, "", "", false, gap("missing-input", f, "needs placeholder "+ph)
			}
			resolved = strings.ReplaceAll(resolved, ph, v)
		}
		argv = append(argv, resolved)
	}
	source := fmt.Sprintf("pipeline:%s/%s flags_verified=%v", chosen.Phase, chosen.Variant, chosen.FlagsVerified)
	if fallback {
		source += " phase-fallback(flow-phase=" + phase + ")"
	}
	return argv, chosen.Stdin, source, chosen.FlagsVerified, nil
}

// BuildFlowArgv derives argv + budget for one flow, or returns
// a *FlowArgvGap naming why not. It is pure: no exec, no file
// IO beyond the embedded pipeline templates, no network.
func BuildFlowArgv(tool string, f ToolFlow, in FlowArgvInput) (*FlowArgvResult, error) {
	if f.Gate == FlowGateManual || f.ArgvBuilder == "manual.taskCard" {
		return nil, gap("manual", f, "manual task card, never auto argv: "+f.ManualReason)
	}
	if strings.HasPrefix(f.Gate, "approve:") {
		class := strings.TrimPrefix(f.Gate, "approve:")
		if !in.Approvals[class] {
			return nil, gap("approve-required", f, "approve:"+class+" not granted")
		}
	}
	budget := DeriveFlowBudget(f, in.HostCapRate, in.Targets, in.UnitsPerTarget)
	if !budget.Offline {
		if len(in.ScopeHosts) == 0 {
			return nil, gap("scope", f, "no scope hosts supplied (fail-closed)")
		}
		// interactsh Host is the OAST server, not the target:
		// scope-checking it would block every callback watch.
		if host := inputHost(in); f.ArgvBuilder != "interactsh.watch" && host != "" && !hostInScope(host, in.ScopeHosts) {
			return nil, gap("scope", f, "target host "+host+" not in scope (fail-closed)")
		}
	}
	var argv []string
	var stdinKind, source string
	verified := true
	var err error
	if coreArgvBuilders[f.ArgvBuilder] {
		argv, stdinKind, err = buildCoreArgv(tool, f, in, budget)
		source = "core-builder:" + f.ArgvBuilder
	} else if f.ArgvBuilder == "laneE2.converted" {
		// Lane I1: the 13 live-pass convert34 flows build via
		// the Lane E2 bounded builder (live benign-control
		// proven 20 Dec 2026). Missing staged input / jq
		// query-id is a named missing-input gap, never a guess.
		e2in := LaneE2Input{Target: in.URL, File: in.InputFile, Out: in.OutputFile, Extra: in.Query}
		if e2in.Target == "" {
			e2in.Target = in.BaseURL
		}
		if tool == "ncat" {
			e2in.Target = in.Host
			if e2in.Target == "" {
				e2in.Target = in.Target
			}
			if p := strings.Split(in.Ports, ",")[0]; p != "" {
				e2in.Port, _ = strconv.Atoi(strings.TrimSpace(p))
			}
		}
		var e2err error
		argv, e2err = BuildLaneE2Argv(f.ID, e2in)
		if e2err != nil {
			return nil, gap("missing-input", f, e2err.Error())
		}
		source = "laneE2-converted:" + f.ID
		verified = true
	} else if f.ArgvBuilder == "laneN4.metasploitAux" {
		// One allowlisted module + one host, resource script is
		// the input file; DB optional -n. Tier D has no code
		// path here by design.
		if in.InputFile == "" {
			return nil, gap("missing-input", f, "metasploit aux needs resource script input_file")
		}
		argv = []string{"wsl", "-d", "kali-linux", "--", "msfconsole", "-n", "-q", "-r", in.InputFile}
		source = "laneN4-metasploit-aux"
		verified = true
	} else if f.ArgvBuilder == "laneN4.newTool" {
		argv, stdinKind, source, verified, err = buildPipelineArgv(tool, f, in)
	} else if aargv, astdin, averified, aok, aerr := allrunLaneAArgv(tool, f, in, budget); aok {
		// ALLRUN Lane A: the 38 former no-builder flows build a
		// bounded argv or a named missing-input gap; gates were
		// checked above and are re-checked by ValidateFlowArgv.
		argv, stdinKind, err = aargv, astdin, aerr
		source = "allrun-laneA:" + tool
		verified = averified
	} else if garg, gstdin, gok, gerr := gapsKeepArgv(tool, f, in); gok {
		argv, stdinKind, err = garg, gstdin, gerr
		source = "gaps-keep-builder:" + tool
		verified = true // VM --help verified 22 Dec 2026
	} else if f1argv, f1stdin, ok, f1err := laneF1NoPipelineArgv(tool, f, in); ok {
		argv, stdinKind, err = f1argv, f1stdin, f1err
		source = "laneF1-no-pipeline:" + tool
		// censys/shodan/cvemap flags help-verified on laptop
		// 20 Dec 2026. Lane L 25 Dec 2026: cewl + openssl
		// VM binary help verified (CeWL 6.1 -d/-m/--lowercase/
		// -w; openssl s_client -help -connect/-servername/
		// -verify_hostname/-showcerts); exploitdb upstream
		// shape proof (searchsploit --json, official README).
		verified = tool == "censys" || tool == "shodan" ||
			tool == "cewl" || tool == "exploitdb" || tool == "openssl"
	} else {
		argv, stdinKind, source, verified, err = buildPipelineArgv(tool, f, in)
	}
	if err != nil {
		return nil, err
	}
	argv = rewriteRateAndParallelism(tool, argv, budget)
	if err := ValidateFlowArgv(tool, f, argv, budget, in.Approvals, in.ScopeHosts); err != nil {
		return nil, err
	}
	return &FlowArgvResult{
		Tool: tool, FlowID: f.ID, Argv: argv, StdinKind: stdinKind,
		Budget: budget, Source: source, FlagsVerified: verified,
		DecisionReason: fmt.Sprintf("argv-built:%s;budget[%s]", source, budget.Reason),
	}, nil
}

// FlowArgvCoverage counts distinct flows by build outcome under
// one synthetic full input. Built flows split by source and
// flags_verified; gaps split by kind. The counts always sum
// to the registry flow total -- no flow is silently dropped.
type FlowArgvCoverage struct {
	Total           int
	Built           int
	BuiltCore       int
	BuiltPipeline   int
	BuiltVerified   int
	BuiltUnverified int
	Gaps            map[string]int
	GapFlows        map[string][]string
}

func CountFlowArgvCoverage(reg *FlowRegistry, in FlowArgvInput) FlowArgvCoverage {
	cov := FlowArgvCoverage{Gaps: map[string]int{}, GapFlows: map[string][]string{}}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			cov.Total++
			res, err := BuildFlowArgv(set.Tool, f, in)
			if err != nil {
				kind := "other"
				if g, ok := err.(*FlowArgvGap); ok {
					kind = g.Kind
				}
				cov.Gaps[kind]++
				cov.GapFlows[kind] = append(cov.GapFlows[kind], f.ID)
				continue
			}
			cov.Built++
			if strings.HasPrefix(res.Source, "core-builder:") {
				cov.BuiltCore++
			} else {
				cov.BuiltPipeline++
			}
			if res.FlagsVerified {
				cov.BuiltVerified++
			} else {
				cov.BuiltUnverified++
			}
		}
	}
	for kind := range cov.GapFlows {
		sort.Strings(cov.GapFlows[kind])
	}
	return cov
}

// FlowBudgetCoverage counts distinct flows by derived-budget
// category under one host cap / work size.
type FlowBudgetCoverage struct {
	Total             int
	Offline           int
	RateDerived       int
	RequestsKnown     int
	RequestsUnbounded int
	ShardNeeded       int
	ApproveRateCapped int
}

func CountFlowBudgetCoverage(reg *FlowRegistry, hostCapRate, targets, unitsPerTarget int) FlowBudgetCoverage {
	var cov FlowBudgetCoverage
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			cov.Total++
			b := DeriveFlowBudget(f, hostCapRate, targets, unitsPerTarget)
			if b.Offline {
				cov.Offline++
			} else {
				cov.RateDerived++
				if strings.Contains(b.Reason, "approve:") {
					cov.ApproveRateCapped++
				}
			}
			if b.RequestsKnown {
				cov.RequestsKnown++
			} else {
				cov.RequestsUnbounded++
			}
			if b.ShardCount > 1 {
				cov.ShardNeeded++
			}
		}
	}
	return cov
}
