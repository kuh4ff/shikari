package discovery

// Generic seeded-flow executor (multiflow-all Lane 2).
//
// Problem this closes: the multiflow worklist can schedule
// only AllVariants (58 distinct variants, 52 of them seeded
// ids); the other seeded flows (443 total) had an argv
// builder (tools.BuildFlowArgv) but no generic execution
// path -- multiflow_wire.go dispatches by variant-table
// ownership and an unowned flow ends
// "signal-producer-missing:no-variant-runner". This executor
// is that missing generic path: ANY seeded flow id ->
// classify -> build argv -> execute through the same lease
// choke point as RunToolVariant (runToolStrat /
// runToolStdinStrat -> runToolCmd: per-host aggregate lease
// with fair rate rewrite, toolwatch progress/stall/hard-cap,
// journal skip records, drift note, raw stream). It does NOT
// parse output and does NOT fabricate signals: the parser
// lane owns that, exactly like RunToolVariant.
//
// Fail-closed contract, in check order (first failure wins,
// every failure is a named gap, nothing launches):
//
//  1. unknown flow id            -> gap unknown-flow
//  2. gate=manual / taskCard     -> gap manual (never builds,
//     even with every approval granted)
//  3. gate=approve:<class>       -> gap approve-required
//     unless the exact class is in Request.Approvals AND
//     Request.ApproveConfirmed is set. Approvals alone (a
//     saved/config grant) never auto-runs an approve flow:
//     exploitation/bruteforce/offline-crack/payloads class
//     work needs the per-run confirmation the caller sets
//     only from an explicit --approve / TUI popup. One class
//     never grants another.
//  4. platform: set.Platform=wsl on windows without WSL, or
//     an argv whose argv0 is the wsl wrapper off-windows
//     (laneN4 metasploit aux builds "wsl -d kali-linux ..."
//     unconditionally) -> gap platform
//  5. builder gap passthrough from tools.BuildFlowArgv:
//     no-builder / missing-input / secret-input / scope /
//     dangerous-flag / approve-required, kind preserved.
//  6. flags_verified=false argv  -> gap flags-unverified
//     unless Request.AllowUnverified (a template nobody
//     verified against --help must not silently run).
//  7. unresolved {{placeholder}} in argv (own-session header
//     placeholder) -> gap session-header-value; the literal
//     placeholder never launches.
//  8. scope: network flows need a non-nil core.Scope and the
//     target host must pass Scope.HostAllowed (out-of-scope
//     wins, wildcard rules apply -- stricter than the
//     builder's suffix check). Every URL host inside argv
//     must also be allowed, offline flows included (an
//     "offline" argv carrying a target URL is network in
//     disguise). Stdin list lines are scope-checked line by
//     line: one out-of-scope line blocks the whole run.
//  9. stdin: builder declares StdinKind but Request.Stdin is
//     empty -> gap missing-input:stdin:<kind> (a host-list
//     tool fed nothing would journal a fake clean empty).
// 10. lease coverage: a network argv from which
//     core.BudgetFromArgv derives no (hosts, rate) would run
//     with NO aggregate lease reservation inside runToolCmd
//     (lease is a no-op without a rate flag + derivable
//     host). That is gap lease-uncovered, never an unleased
//     burst. Offline argv is exempt (no host lease by
//     design) and says so in the outcome.
//
// DryRun stops after classification+build and returns
// State=dry-run-built with the redacted argv: the hisaab
// path. Header values are redacted in Outcome.Argv always;
// the real argv exists only inside the exec call.

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strings"

	"shikari/core"
	"shikari/tools"
)

// FlowExecRequest is one generic-executor job.
type FlowExecRequest struct {
	Scope  *core.Scope // required for network flows, fail-closed
	OutDir string
	FlowID string
	Input  tools.FlowArgvInput
	Stdin  string // host/URL list payload when the builder declares StdinKind

	// Approvals are exact approve classes granted for this
	// hunt (same tokens as tools.FlowArgvInput.Approvals).
	// ApproveConfirmed is the per-run user confirmation
	// (--approve token / TUI popup) without which NO
	// approve:* flow executes, however it was granted.
	Approvals        map[string]bool
	ApproveConfirmed bool

	AllowUnverified bool   // run flags_verified=false argv anyway
	GOOS            string // "" = runtime.GOOS (tests pin it)
	WSLAvailable    bool   // windows only: kali WSL probed present
	DryRun          bool   // classify+build only, never launch
}

// FlowExecOutcome is the terminal record of one job. State is
// one of: ran, dry-run-built, gap, tool-missing,
// not-launched. GapKind is set when State=gap.
type FlowExecOutcome struct {
	FlowID        string
	Tool          string // seeded tool name
	Binary        string // argv[0] actually exec'd (may differ: searchsploit, wsl, ...)
	Platform      string // set.Platform: wsl|either|native|""
	Gate          string
	State         string
	GapKind       string
	Reason        string
	Argv          []string // redacted; nil when nothing built
	Source        string   // builder provenance from BuildFlowArgv
	FlagsVerified bool
	StdinKind     string
	Offline       bool
	LeaseCovered  bool // core.BudgetFromArgv derives hosts+rate
	Budget        tools.DerivedFlowBudget
	Status        ToolStatus
	Output        []byte

	argvReal   []string // unredacted, exec-only, never ledgered
	targetHost string
}

func flowExecGap(req FlowExecRequest, set tools.ToolFlowSet, f tools.ToolFlow, kind, reason string) FlowExecOutcome {
	return FlowExecOutcome{
		FlowID: f.ID, Tool: set.Tool, Platform: set.Platform, Gate: f.Gate,
		State: "gap", GapKind: kind, Reason: reason,
	}
}

// exploitClassToolName is the one exploit-class tool list,
// shared in spirit with the bridge wire: a seeded flow of one
// of these tools must never unlock on payloads approval.
func exploitClassToolName(tool string) bool {
	switch tool {
	case "sqlmap", "ghauri", "commix", "metasploit", "msfconsole",
		"xsser", "hydra", "hashcat", "john", "zaproxy", "swaks":
		return true
	}
	return false
}

// exploitChokeBlocks reports whether the exploit choke holds
// this flow: exploit-class tool whose gate is not its own
// proper approve class (payloads/auto/empty/manual handled
// earlier), without exact per-run exploit approval.
func exploitChokeBlocks(tool, gate string, approvals map[string]bool, confirmed bool) bool {
	if !exploitClassToolName(tool) {
		return false
	}
	if strings.HasPrefix(gate, "approve:") && gate != "approve:payloads" {
		return false // proper class gate above decides
	}
	return !approvals["exploit"] || !confirmed
}

// LookupSeededFlow finds one seeded flow by id.
func LookupSeededFlow(flowID string) (tools.ToolFlowSet, tools.ToolFlow, bool) {
	for _, set := range tools.SeedFlowRegistry().Sets {
		for _, f := range set.Flows {
			if f.ID == flowID {
				return set, f, true
			}
		}
	}
	return tools.ToolFlowSet{}, tools.ToolFlow{}, false
}

func (r FlowExecRequest) goos() string {
	if r.GOOS != "" {
		return r.GOOS
	}
	return runtime.GOOS
}

// scopeRootsForBuilder derives builder ScopeHosts from the
// core scope when the caller did not supply them. The
// builder's suffix check is only a pre-filter; HostAllowed
// below is the authority.
func scopeRootsForBuilder(s *core.Scope, supplied []string) []string {
	if len(supplied) > 0 {
		return supplied
	}
	if s == nil {
		return nil
	}
	var roots []string
	if s.Target != "" {
		roots = append(roots, strings.ToLower(s.Target))
	}
	for _, e := range s.InScope {
		e = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(e, "*.")))
		if e != "" {
			roots = append(roots, e)
		}
	}
	return roots
}

// flowTargetHost derives the host a job touches from its
// input, URL fields first. "" when the job names no host
// (offline artifact work).
func flowTargetHost(in tools.FlowArgvInput) string {
	for _, raw := range []string{in.URL, in.BaseURL} {
		if h := variantTargetHost(raw); h != "" {
			return h
		}
	}
	for _, raw := range []string{in.Host, in.Target, in.Domain} {
		if h := variantTargetHost(raw); h != "" {
			return h
		}
	}
	return ""
}

// argvURLHosts lists distinct hosts named by URL tokens in argv.
func argvURLHosts(argv []string) []string {
	seen := map[string]bool{}
	var hosts []string
	for _, tok := range argv {
		if !strings.Contains(tok, "://") {
			continue
		}
		if u, err := url.Parse(tok); err == nil && u.Hostname() != "" {
			h := strings.ToLower(u.Hostname())
			if !seen[h] {
				seen[h] = true
				hosts = append(hosts, h)
			}
		}
	}
	sort.Strings(hosts)
	return hosts
}

// redactFlowArgv hides header values in a ledger copy.
func redactFlowArgv(argv []string) []string {
	out := append([]string{}, argv...)
	for i, a := range out {
		if (a == "-H" || a == "--headers" || a == "-header" || a == "--header") && i+1 < len(out) {
			out[i+1] = "<redacted-header>"
		}
		if strings.HasPrefix(a, "--headers=") {
			out[i] = "--headers=<redacted-header>"
		}
	}
	return out
}

// PlanFlowExec classifies and builds one seeded flow without
// launching anything. ExecuteFlowExec is Plan + choke point.
func PlanFlowExec(req FlowExecRequest) FlowExecOutcome {
	set, f, ok := LookupSeededFlow(req.FlowID)
	if !ok {
		return FlowExecOutcome{FlowID: req.FlowID, State: "gap",
			GapKind: "unknown-flow", Reason: "flow id not in seeded registry: " + req.FlowID}
	}
	// 2. Manual never builds, approvals or not.
	if f.Gate == tools.FlowGateManual || f.ArgvBuilder == "manual.taskCard" {
		return flowExecGap(req, set, f, "manual",
			"manual task card, never auto argv: "+f.ManualReason)
	}
	// 3. Approve gate: exact class + per-run confirmation.
	if strings.HasPrefix(f.Gate, "approve:") {
		class := strings.TrimPrefix(f.Gate, "approve:")
		if !req.Approvals[class] {
			return flowExecGap(req, set, f, "approve-required",
				"approve:"+class+" not granted (exact class only, no cross-grant)")
		}
		if !req.ApproveConfirmed {
			return flowExecGap(req, set, f, "approve-required",
				"approve:"+class+" granted but not per-run confirmed; approve flows never auto-run")
		}
	}
	// 3b. Exploit-class choke (0.153 regression + backend
	// audit): every exploit-class tool (the bridge list:
	// sqlmap/ghauri/commix/metasploit/msfconsole/xsser/hydra/
	// hashcat/john/zaproxy/swaks) needs exact exploit approval
	// when its seeded gate is payloads/auto/empty -- payloads
	// never unlocks it. A flow gated by its own proper class
	// (approve:bruteforce, approve:offline-crack,
	// approve:mail-send, ...) stays governed by that exact
	// class check above, never cross-granted.
	if exploitChokeBlocks(set.Tool, f.Gate, req.Approvals, req.ApproveConfirmed) {
		return flowExecGap(req, set, f, "approve-required",
			"exploit-class tool "+set.Tool+": exact --approve exploit per-run required, payloads approval does not cover it")
	}
	// 4a. Platform pre-check (builder may still emit a wsl
	// wrapper; that is re-checked on the built argv below).
	if set.Platform == "wsl" && req.goos() == "windows" && !req.WSLAvailable {
		return flowExecGap(req, set, f, "platform",
			"tool platform=wsl and WSL not probed available on windows")
	}
	// 5. Build argv. Approvals/scope roots are injected so the
	// builder's own gate checks see the same grant set.
	in := req.Input
	in.Approvals = req.Approvals
	in.ScopeHosts = scopeRootsForBuilder(req.Scope, in.ScopeHosts)
	res, err := tools.BuildFlowArgv(set.Tool, f, in)
	if err != nil {
		kind := "other"
		if g, isGap := err.(*tools.FlowArgvGap); isGap {
			kind = g.Kind
		}
		return flowExecGap(req, set, f, kind, err.Error())
	}
	out := FlowExecOutcome{
		FlowID: f.ID, Tool: set.Tool, Platform: set.Platform, Gate: f.Gate,
		Argv: redactFlowArgv(res.Argv), Source: res.Source,
		FlagsVerified: res.FlagsVerified, StdinKind: res.StdinKind,
		Offline: res.Budget.Offline, Budget: res.Budget,
	}
	if len(res.Argv) > 0 {
		out.Binary = res.Argv[0]
	}
	gap := func(kind, reason string) FlowExecOutcome {
		out.State, out.GapKind, out.Reason = "gap", kind, reason
		return out
	}
	// 4b. wsl-wrapper argv off-windows (or windows w/o WSL).
	if out.Binary == "wsl" && (req.goos() != "windows" || !req.WSLAvailable) {
		return gap("platform", "builder emits wsl wrapper argv; goos="+req.goos()+
			" wsl_available="+fmt.Sprint(req.WSLAvailable))
	}
	// 6. Unverified template argv held by default.
	if !res.FlagsVerified && !req.AllowUnverified {
		return gap("flags-unverified",
			"argv source "+res.Source+" is flags_verified=false; held until verified or AllowUnverified")
	}
	// 7. Session placeholder never launches literally.
	for _, a := range res.Argv {
		if strings.Contains(a, "{{") {
			return gap("session-header-value",
				"argv carries unresolved placeholder; own-session header value must be substituted by the session lane")
		}
	}
	// 8. Scope fail-closed.
	targetHost := flowTargetHost(in)
	if !res.Budget.Offline {
		if req.Scope == nil {
			return gap("scope", "network flow with nil scope (fail-closed)")
		}
		if targetHost == "" {
			return gap("scope", "network flow names no target host (fail-closed)")
		}
		if !req.Scope.HostAllowed(targetHost) {
			return gap("scope", "target host "+targetHost+" not in scope (fail-closed)")
		}
	}
	for _, h := range argvURLHosts(res.Argv) {
		if req.Scope == nil || !req.Scope.HostAllowed(h) {
			return gap("scope", "argv url host "+h+" not in scope (fail-closed)")
		}
	}
	// 8b. Hunt-next7 surface-truth pre-checks: a domain-only
	// tool fed an IP literal, or a TLS tool fed a proven
	// plain-http origin, can only fail/degrade -- next6 lab
	// journalled findomain/gitlab-subdomains/assetfinder/
	// sigsubs (IP) and sslscan/openssl/testssl/whois
	// (http/IP) as failed/degraded-empty, jo asal me
	// not-applicable surface hai. Named gap, launch 0.
	// Domain target / https origin par kuch nahi badalta.
	if kind, reason := flowSurfaceNA(set.Tool, in, targetHost); kind != "" {
		return gap(kind, reason)
	}
	// 9. Declared stdin must actually be supplied, and every
	// list line scope-checked.
	if res.StdinKind != "" && strings.TrimSpace(req.Stdin) == "" {
		return gap("missing-input", "needs stdin:"+res.StdinKind+" list payload")
	}
	if strings.TrimSpace(req.Stdin) != "" && !res.Budget.Offline {
		for _, line := range strings.Split(req.Stdin, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			// Next9: wordlist stdin line label hai, host
			// nahi (shuffledns brute: shabd -d domain ke
			// neeche judta hai, domain upar scope-checked
			// hai). Label shape derivation bound me
			// validate hoti hai; dot/slash wala shabd
			// yahan bhi refuse, scope se bahar nahi jayega.
			if res.StdinKind == "wordlist" {
				if strings.ContainsAny(line, "./: ") {
					return gap("scope", "stdin wordlist line "+line+" is not a single label (fail-closed, whole run blocked)")
				}
				continue
			}
			h := variantTargetHost(line)
			if h == "" || req.Scope == nil || !req.Scope.HostAllowed(h) {
				return gap("scope", "stdin line host "+h+" not in scope (fail-closed, whole run blocked)")
			}
		}
	}
	// 10. Lease coverage for network argv.
	_, _, leaseOK := core.BudgetFromArgv(res.Argv, req.Stdin)
	out.LeaseCovered = leaseOK
	if !res.Budget.Offline && !leaseOK {
		return gap("lease-uncovered",
			"argv carries no derivable (hosts, rate) lease slice; running it would bypass the per-host aggregate lease")
	}
	out.State = "dry-run-built"
	out.Reason = "argv built via " + res.Source
	if res.Budget.Offline {
		out.Reason += "; offline: no host lease by design"
	}
	// Stash the real argv for ExecuteFlowExec via a package
	// handoff is deliberately NOT done: Execute re-plans and
	// rebuilds, so a plan can never be replayed stale.
	out.argvReal = res.Argv
	out.targetHost = targetHost
	return out
}

// flowSurfaceNA names the not-applicable surface a built
// argv provably cannot scan, or "" when it can. Only
// proven facts gate: IP-literal target for domain-only
// enumeration tools, private/loopback IP for whois, and a
// plain-http origin (no TLS port proven) for TLS tools.
// A domain target, an https origin, or an explicit
// host:port TLS argv never gaps here.
func flowSurfaceNA(tool string, in tools.FlowArgvInput, targetHost string) (string, string) {
	host := strings.ToLower(strings.TrimSpace(targetHost))
	ip := net.ParseIP(host)
	switch tool {
	case "findomain", "gitlab-subdomains", "assetfinder", "sigsubs",
		"subfinder", "amass", "chaos", "github-subdomains",
		"dnsrecon", "theharvester", "urlcrazy":
		if ip != nil {
			return "not-applicable", tool + ": domain-enumeration tool, target " + host + " is an IP literal -- no domain surface to enumerate (not covered, not a failure)"
		}
	case "whois":
		// NEXT138: scope-configured whois server ho to IP
		// target par bhi named in-scope domain ka record
		// usi server se milta hai -- NA nahi.
		if ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) &&
			strings.TrimSpace(in.WhoisServer) == "" {
			return "not-applicable", "whois: " + host + " is a private/loopback IP -- no registry record exists (not covered, not a failure)"
		}
	case "sslscan", "testssl", "openssl", "sslyze":
		// Only an IP/localhost http origin gaps: a domain
		// served over http may still terminate TLS on 443,
		// and that probe stays a real run. An IP literal
		// with a proven plain-http origin has no such
		// second surface claim in scope.
		if ip == nil && host != "localhost" {
			return "", ""
		}
		for _, raw := range []string{in.BaseURL, in.URL} {
			if u, err := url.Parse(strings.TrimSpace(raw)); err == nil &&
				u.Scheme == "http" && strings.EqualFold(u.Hostname(), host) {
				return "not-applicable", tool + ": TLS tool, proven origin " + u.Scheme + "://" + u.Host + " is plain http -- no TLS surface at the argv address (not covered, not a failure)"
			}
		}
	}
	return "", ""
}

// ExecuteFlowExec plans, then launches a built argv through
// the lease/toolwatch choke point. Gap outcomes launch
// nothing. A missing binary is tool-missing, a lease denial
// or scope refusal inside the choke is not-launched --
// neither is ever upgraded to a fake "ran".
func ExecuteFlowExec(req FlowExecRequest) FlowExecOutcome {
	out := PlanFlowExec(req)
	if out.State != "dry-run-built" {
		return out
	}
	if req.DryRun {
		return out
	}
	argv := out.argvReal
	timeout := out.Budget.TimeoutS
	if timeout <= 0 {
		timeout = 300
	}
	if timeout > 1800 {
		timeout = 1800
	}
	var raw []byte
	var st ToolStatus
	if out.Offline {
		// Offline argv has no target host for RunToolVariant's
		// scope gate; it still goes through runToolCmd (lease
		// no-op by design, toolwatch + journal + drift live).
		if req.Stdin != "" {
			raw, st = runToolStdinStrat(req.OutDir, out.Binary, timeout, req.Stdin, nil, argv[1:]...)
		} else {
			raw, st = runToolStrat(req.OutDir, out.Binary, timeout, nil, argv[1:]...)
		}
	} else {
		raw, st = RunToolVariant(req.Scope, req.OutDir, out.targetHost, out.Binary, argv, req.Stdin, timeout)
	}
	out.Status = st
	out.Output = raw
	// Hunt-next7 output-file channel: whatweb --log-json=,
	// ferox -o, nmap -oX <file>, getJS --output, sslscan
	// --xml= apna asal output file me likhte hain, stdout
	// khaali rehta hai. Bridge parser sirf outcome.Output
	// padhta tha, isliye file me records hote hue bhi job
	// degraded-empty/no-records fail hota tha (next6:
	// whatweb 404B file, registry degraded). Declared
	// output file (argv se, outDir/cwd resolve, 1MiB cap)
	// Output me jodo taaki parse asal records dekhe.
	// Secret-bearing tools ka output yahan bhi nahi khulta:
	// unka journal suppression alag lane hai aur bridge
	// parse unke liye records mint nahi karta.
	if st.Ran && !core.SensitiveToolOutputMode(out.Tool, argv) {
		for _, p := range core.ArgvOutputFiles(argv) {
			rp, n := core.ResolveArgvOutputFile(p, req.OutDir)
			if rp == "" || n == 0 {
				continue
			}
			data, err := os.ReadFile(rp)
			if err != nil || len(data) == 0 {
				continue
			}
			if len(data) > 1<<20 {
				data = data[:1<<20]
			}
			if len(out.Output) > 0 && !strings.HasSuffix(string(out.Output), "\n") {
				out.Output = append(out.Output, '\n')
			}
			out.Output = append(out.Output, data...)
		}
	}
	switch {
	case !st.Found:
		out.State = "tool-missing"
		out.Reason = "binary " + out.Binary + " not found (named skip): " + st.Note
	case !st.Ran:
		out.State = "not-launched"
		out.Reason = st.Note
	default:
		out.State = "ran"
		out.Reason = st.Note
	}
	return out
}

// FlowExecClassification is the distinct-count hisaab over
// every seeded flow under one request template (DryRun
// forced). Counts sum to Total; ByGapKind sums to Total-Built.
type FlowExecClassification struct {
	Total     int
	Built     int // dry-run-built distinct flows
	ByGapKind map[string]int
	GapFlows  map[string][]string
	BuiltIDs  []string
	Outcomes  []FlowExecOutcome
}

// ClassifySeededFlows plans every seeded flow exactly once
// under the template request (its FlowID is overwritten per
// flow). This is the audit instrument: har seeded flow ke
// liye argv asal ban sakta hai ya named gap, gin kar.
func ClassifySeededFlows(template FlowExecRequest) FlowExecClassification {
	cls := FlowExecClassification{
		ByGapKind: map[string]int{}, GapFlows: map[string][]string{},
	}
	seen := map[string]bool{}
	for _, set := range tools.SeedFlowRegistry().Sets {
		for _, f := range set.Flows {
			if seen[f.ID] {
				continue // distinct count: a dupe id counts once
			}
			seen[f.ID] = true
			req := template
			req.FlowID = f.ID
			req.DryRun = true
			// Next9 census mirror: bridge shuffledns
			// brute ko curated bounded stdin wordlist
			// supply karta hai; census wahi supply
			// mirror kare warna cover census me dikhega
			// hi nahi (template stdin host line hai).
			if strings.HasPrefix(f.ID, "shuffledns.") &&
				(strings.Contains(f.ID, "brute") ||
					strings.Contains(f.ID, "wildcard")) {
				req.Stdin = core.ShufflednsBoundedWordlist
			}
			// Next10 census mirror: dnsrecon brt bridge
			// supply waisa hi.
			if f.ID == "dnsrecon.f3-t-brt-brute-wildcard" {
				req.Stdin = core.DnsreconBoundedWordlist
			}
			out := PlanFlowExec(req)
			cls.Total++
			cls.Outcomes = append(cls.Outcomes, out)
			if out.State == "dry-run-built" {
				cls.Built++
				cls.BuiltIDs = append(cls.BuiltIDs, f.ID)
			} else {
				cls.ByGapKind[out.GapKind]++
				cls.GapFlows[out.GapKind] = append(cls.GapFlows[out.GapKind], f.ID)
			}
		}
	}
	sort.Strings(cls.BuiltIDs)
	for k := range cls.GapFlows {
		sort.Strings(cls.GapFlows[k])
	}
	return cls
}
