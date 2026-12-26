package orchestrate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"shikari/core/events"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"shikari/core"
	"shikari/core/procguard"
	"shikari/core/selfsolve"
	"shikari/core/store"
	"shikari/core/strategy"
	"shikari/core/targettype"
	"shikari/core/toolwatch"
	"shikari/discovery"
	"shikari/tools"
)

// Config builds a DefaultDAG. Scope/Client are optional: when a
// *core.Scope is supplied the in-process fallbacks fetch through
// the Scope Guard at 5 req/sec; without one they use a plain
// 15s-timeout HTTP client and only touch the target host.
// Safe must be true — DefaultDAG refuses to build otherwise.
type Config struct {
	Target  string // hostname, e.g. kuashal.tech (no scheme, no port unless twin)
	BaseURL string // e.g. https://kuashal.tech or http://127.0.0.1:12777
	Scope   *core.Scope
	Client  *core.Client
	Safe    bool

	// ToolTimeout bounds any single external tool invocation.
	// 0 = 5 minutes.
	ToolTimeout time.Duration
	// MaxRetries bounds retries per runner (0 = 2, i.e. 3 attempts).
	MaxRetries int

	// ForceKatanaZero is a test/demo hook: the crawl primary
	// returns 0 URLs without invoking katana, reproducing the
	// known kuashal.tech behaviour (katana crawls 0 URLs on the
	// JS-heavy target) deterministically. Never set in production.
	ForceKatanaZero bool
	// JSChunkURLs is a test/demo hook: extra chunk URLs the
	// JS-chunk fallback fetches in addition to <script src>
	// URLs found on the homepage. The demo points it at the
	// twin's seeded chunk (/static/app.js).
	JSChunkURLs []string

	// Adapter runners for the hunt phases. Nil means the step
	// reports "skipped: adapter not wired" (plan/62 §6) — the
	// final agent supplies runners that call cmdHunt /
	// cmdValidate / cmdReport in main.go.
	HunterRunner   Runner
	ValidateRunner Runner
	ReportRunner   Runner

	// Solver is the self-solving engine (plan/69). Nil means the
	// DAG runs without self-solving advice; when set, DefaultDAG
	// wires it onto the DAG so failed steps are classified and
	// their recommended strategy logged + recorded (advise-only).
	Solver *selfsolve.Engine

	// Strategy is the Brain v2 strategy engine (Phase B). Nil
	// means the DAG runs without strategy selection: the ffuf
	// fallback uses its fixed argv (old behaviour). When set,
	// DefaultDAG wires it onto the DAG so the ffuf fallback gets
	// an engine-selected strategy (budget 3, deterministic).
	Strategy *strategy.Engine
	// RunDir is the run directory the strategy audit is written
	// to (strategy.json via WriteArtifacts). Empty means "no
	// audit write" (the DAG still collects selections in State).
	RunDir string
	// RunID is the per-run identifier that seeds strategy
	// selection. Empty means DefaultDAG generates a fresh run
	// ID (strategy.NewRunID); tests set it explicitly.
	RunID string
}

// DefaultDAG builds the 10-step pipeline for cfg. It validates the
// DAG before returning; a validation error means the pipeline
// definition itself is broken, not the target.
func DefaultDAG(cfg Config) (*DAG, error) {
	if !cfg.Safe {
		return nil, fmt.Errorf("orchestrate: refusing to build DAG without --safe")
	}
	if strings.TrimSpace(cfg.Target) == "" {
		return nil, fmt.Errorf("orchestrate: target is empty")
	}
	base := cfg.BaseURL
	if base == "" {
		base = "https://" + cfg.Target
	}
	// RunID defaults to a fresh run ID so each DAG run explores
	// a different part of the strategy space; an explicit
	// cfg.RunID (tests) is kept. Defaulted here (before the
	// runnerEnv is built) so the DAG and its runners share it.
	if cfg.RunID == "" {
		cfg.RunID = strategy.NewRunID()
	}
	toolTimeout := cfg.ToolTimeout
	if toolTimeout == 0 {
		toolTimeout = 5 * time.Minute
	}
	// capStep bounds a step's hardcoded timeout by the caller's
	// ToolTimeout: an explicit small bound (demo/tests) must
	// actually bound every step, or an advisory step (ports,
	// fingerprint) can starve the required steps behind it.
	// Default ToolTimeout (5m) leaves the hardcodes unchanged.
	capStep := func(d time.Duration) time.Duration {
		if toolTimeout < d {
			return toolTimeout
		}
		return d
	}
	maxRetries := cfg.MaxRetries
	st := NewState(cfg.Target, base)
	_ = st
	r := &runnerEnv{cfg: cfg, base: base, toolTimeout: toolTimeout}

	hunter := cfg.HunterRunner
	if hunter == nil {
		hunter = adapterRunner("hunters")
	}
	validate := cfg.ValidateRunner
	if validate == nil {
		validate = adapterRunner("validate")
	}
	report := cfg.ReportRunner
	if report == nil {
		report = adapterRunner("report")
	}

	d := &DAG{Steps: []*Step{
		{ID: StepSubdomains, Name: "subdomain enumeration",
			Outputs: []string{KeySubdomains}, Required: true,
			Primary: r.subfinder, MaxRetries: maxRetries, Timeout: toolTimeout,
			Union: []NamedRunner{
				{Name: "amass", Run: r.amass},
				{Name: "assetfinder", Run: r.assetfinder},
			},
			Fallbacks: []NamedRunner{
				{Name: "seed-target-only", Run: r.seedTarget},
			}},
		{ID: StepLiveHosts, Name: "live-host probing",
			Inputs: []string{KeySubdomains}, Outputs: []string{KeyLiveHosts}, Required: true,
			Primary: r.httpx, MaxRetries: maxRetries, Timeout: toolTimeout,
			Fallbacks: []NamedRunner{
				{Name: "builtin-http-probe", Run: r.builtinProbe},
			}},
		{ID: StepPorts, Name: "port scan (naabu/nmap only)",
			Inputs: []string{KeyLiveHosts}, Outputs: []string{KeyPorts}, Required: false,
			Primary: r.naabu, MaxRetries: maxRetries, Timeout: capStep(2 * time.Minute),
			Union: []NamedRunner{
				{Name: "nmap", Run: r.nmap},
			},
			Fallbacks: []NamedRunner{
				// Deliberately NO TCP-connect fallback (plan/29):
				// VM egress proxy makes it false-positive-prone.
			}},
		{ID: StepCrawl, Name: "crawl",
			Inputs: []string{KeyLiveHosts}, Outputs: []string{KeyURLs}, Required: true,
			Primary: r.katana, MaxRetries: maxRetries, Timeout: toolTimeout,
			Union: []NamedRunner{
				{Name: "gau", Run: r.gau},
				{Name: "waybackurls", Run: r.waybackurls},
			},
			Fallbacks: []NamedRunner{
				{Name: "js-chunk-parse", Run: r.jsChunkFallback},
			}},
		{ID: StepEndpoints, Name: "endpoint inventory",
			// Plan/64: input is live-hosts, NOT urls — the step must
			// run even when the crawl produced 0 URLs, so the
			// ffuf/gobuster fallbacks get their turn. When the
			// crawl DID produce URLs the merge is the primary; when
			// it produced none the primary yields 0 (it does NOT
			// invent the base URL as an endpoint) and the fallback
			// chain fires.
			Inputs: []string{KeyLiveHosts}, Outputs: []string{KeyEndpoints}, Required: true,
			Primary: r.endpoints, MaxRetries: maxRetries, Timeout: capStep(time.Minute),
			Union: []NamedRunner{
				{Name: "ffuf", Run: r.ffufFallback},
			},
			Fallbacks: []NamedRunner{
				{Name: "gobuster", Run: r.gobusterFallback},
			}},
		{ID: StepFingerprint, Name: "fingerprint / SBOM",
			Inputs: []string{KeyLiveHosts}, Outputs: []string{KeyFingerprint}, Required: false,
			Primary: r.webanalyze, MaxRetries: maxRetries, Timeout: capStep(2 * time.Minute),
			Fallbacks: []NamedRunner{
				{Name: "httpx-tech-detect", Run: r.httpxTechDetect},
				{Name: "builtin-headers", Run: r.builtinHeaders},
			}},
		{ID: StepTargetType, Name: "target classification (strategy)",
			// Plan/68: AFTER discovery (endpoints + fingerprint),
			// BEFORE hunt. Inputs are endpoints only — the
			// classifier scores what exists and answers "unknown"
			// when the evidence is thin, so an empty fingerprint
			// never blocks it. Pure function over State: no
			// network, no tools, no payloads. Advisory (not
			// Required): an unknown classification still produces
			// a generic plan, and the run continues.
			Inputs: []string{KeyEndpoints}, Outputs: []string{KeyTargetType}, Required: false,
			Primary: r.targettype, Timeout: capStep(time.Minute)},
		{ID: StepHunters, Name: "per-class hunters",
			Inputs: []string{KeyEndpoints}, Outputs: []string{KeyCandidates}, Required: false,
			Primary: hunter, MaxRetries: maxRetries, Timeout: toolTimeout},
		{ID: StepValidate, Name: "validate (3-pass re-confirmation)",
			Inputs: []string{KeyCandidates}, Outputs: []string{KeyConfirmed}, Required: false,
			Primary: validate, MaxRetries: maxRetries, Timeout: toolTimeout},
		{ID: StepReport, Name: "report (md/html/SARIF)",
			// Report is the main deliverable: its input is the
			// candidate set + validate verdicts, not confirmed>0.
			// A 0-confirmed run (all needs-review/rejected) still
			// owes the honest report; gating on KeyConfirmed
			// silently skipped it (18 Dec 2026 final suite).
			Inputs: []string{KeyCandidates}, Outputs: []string{KeyReport}, Required: false,
			Primary: report, MaxRetries: maxRetries, Timeout: toolTimeout},
	}}
	// Self-solving engine (plan/69): wired from cfg, nil when the
	// caller did not supply one.
	d.Solver = cfg.Solver
	// Brain v2 strategy engine (Phase B): wired from cfg, nil
	// when the caller did not supply one. RunID was defaulted
	// at the top of DefaultDAG (shared with the runners).
	d.Strategy = cfg.Strategy
	d.RunDir = cfg.RunDir
	d.RunID = cfg.RunID
	// Plan/67 per-tool pipelines: the exact argv lists the runners
	// in this file use must match tools/pipelines.json. A runner
	// that drifts from its pipeline definition fails DAG
	// construction loudly, before any target is touched. The
	// gobuster -w value below is a stand-in: the real runner
	// writes a temp wordlist file, and the {wordlist} template
	// token matches any single argument.
	wired := map[string][][]string{
		"subfinder":   {{"-d", cfg.Target, "-silent", "-json", "-rl", "5", "-timeout", "15", "-max-time", "3", "-duc"}},
		"amass":       {{"enum", "-d", cfg.Target}, {"subs", "-d", cfg.Target, "-names"}},
		"assetfinder": {{"--subs-only", cfg.Target}},
		"httpx":       {{"-silent", "-json", "-td", "-title", "-rl", "5", "-t", "10", "-duc", "-timeout", "10", "-retries", "1"}, {"-silent", "-json", "-td", "-rl", "5", "-t", "10", "-duc", "-timeout", "10", "-retries", "1"}},
		"naabu":       {{"-host", cfg.Target, "-top-ports", "100", "-rate", "5", "-c", "5", "-silent", "-json", "-duc", "-Pn", "-verify", "-retries", "1", "-timeout", "2s"}},
		"nmap":        {{"--unprivileged", "-Pn", "-sV", "--version-light", "-oX", "-", "--top-ports", "20", "--max-rate", "5", cfg.Target}},
		"katana":      {discovery.KatanaArgs(base, 5)},
		"gau":         {{"--subs", "--threads", "1", "--timeout", "15", "--retries", "1"}}, // batch09 pins
		"waybackurls": {{}},
		"webanalyze":  {WebanalyzeArgs(base, "technologies.json")},                                                                                                                // stand-in path like gobuster -w: real runner passes the provisioned file beside the binary; template token is {apps_file}
		"ffuf":        {{"-u", base + "/FUZZ", "-w", "-", "-mc", "200,301,302,403", "-s", "-rate", "5", "-t", "2", "-ac", "-timeout", "5", "-noninteractive", "-maxtime", "300"}}, // NEXT23 bounded like every other ffuf argv // batch09: -t vendor 40, -ac kills soft-404 FP (live lab) // base argv (common-paths). Phase B: when a strategy engine is set, the fallback's RUNTIME argv varies per the selected strategy (profile-governed: wordlist, extensions, status-match, recursion, filter, method) — the drift check guards the declared base argv at construction; the strategy variation is validated by the strategy-profile loader, not by this map.
		"gobuster":    {{"dir", "-u", base, "-w", "shikari-gobuster-wordlist.txt", "-t", "2", "--delay", "400ms", "-s", "200,301,302,403", "-q", "--no-progress", "-e", "--status-codes-blacklist="}},
	}
	if err := tools.ValidateDefaultWiredInvocations(wired); err != nil {
		return nil, err
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return d, nil
}

// adapterRunner is the placeholder for hunters/validate/report
// until the final agent wires them to main.go (plan/62 §6).
func adapterRunner(name string) Runner {
	return func(_ context.Context, _ *State) (*StepOutput, error) {
		return nil, fmt.Errorf("%w: %s step", ErrAdapterNotWired, name)
	}
}

// runnerEnv carries the config the real runners need.
type runnerEnv struct {
	cfg         Config
	base        string
	toolTimeout time.Duration
}

// runTool resolves a catalog tool (bundled bin/ FIRST, then
// ~/workspace/bin, $SHIKARI_TOOLS_DIR, ~/bin, exe dir, PATH —
// tools/resolve.go, the fresh-dir fix) and runs it with a timeout.
// A missing binary returns ErrToolNotFound (never retried).
// A non-zero exit with output returns the output plus an error so
// the caller can still parse partial output if it wants.
func (r *runnerEnv) runTool(ctx context.Context, name string, stdin string, args ...string) ([]byte, error) {
	// Lane C toolwatch: child ctx so the watcher owns the
	// kill lever; parent (DAG hard backstop) still bounds.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Plan/88: dynamic execution. Native first; a linux-only
	// tool that does not resolve natively runs inside WSL when a
	// distro is available, and warns when neither is.
	var cmd *exec.Cmd
	var argv []string
	if path, _, ok := tools.Resolve(name); ok {
		argv = append([]string{name}, args...)
		cmd = exec.CommandContext(ctx, path, args...)
	} else if tool := tools.LookupTool(name); tool != nil && !tool.SupportsCurrentOS() {
		if distro, wslOK := tools.WSLAvailable(); wslOK {
			// Lane C: probe-failure is not proven-missing.
			// An inconclusive probe names itself; only a
			// guest-proven absence earns the install hint.
			guestPath, present, probeErr := tools.WSLToolPresentE(distro, tool.Binary)
			if probeErr != nil {
				return nil, fmt.Errorf("%s presence in WSL distro %q could not be verified (%v) - NOT proven missing; retry when the WSL guest answers", name, distro, probeErr)
			}
			if !present {
				if hint := tools.WSLInstallHint(distro, tool); hint != "" {
					return nil, fmt.Errorf("%w: %s is linux-only and not installed in WSL (%s); install with: %s", ErrToolNotFound, name, distro, hint)
				}
				return nil, fmt.Errorf("%w: %s is linux-only and not installed in WSL (%s)", ErrToolNotFound, name, distro)
			}
			exe := guestPath
			if exe == "" {
				exe = tool.Binary
			}
			argv = append([]string{"wsl", "-d", distro, exe}, args...)
			cmd = tools.WSLCommandContext(ctx, distro, exe, args...)
		} else {
			return nil, fmt.Errorf("%w: %s is linux-only \u2014 %s", ErrToolNotFound, name, tools.WSLWarning())
		}
	} else {
		return nil, fmt.Errorf("%w: %s (%s)", ErrToolNotFound, name, tools.MissingNote())
	}
	// Root-cause lane B: DAG tools (katana/ffuf/gau/naabu/nmap/
	// httpx/subfinder) reserve the aggregate rate lease like
	// every other lane; no reservation, no launch.
	lease, leaseHosts, fairArgv, leaseErr := core.AcquireArgvLeaseFair(argv, stdin, 2*time.Minute)
	if leaseErr != nil {
		core.JournalToolRun(name, argv, -1, 0, nil, nil, "skipped: "+leaseErr.Error())
		return nil, leaseErr
	}
	if lease != nil {
		defer lease.Release()
	}
	if len(fairArgv) == len(argv) {
		argv = fairArgv
		if path, _, ok := tools.Resolve(name); ok {
			cmd = exec.CommandContext(ctx, path, argv[1:]...)
		} else if tool := tools.LookupTool(name); tool != nil && !tool.SupportsCurrentOS() {
			if distro, wslOK := tools.WSLAvailable(); wslOK && len(argv) > 4 {
				cmd = tools.WSLCommandContext(ctx, distro, tool.Binary, argv[4:]...)
			}
		}
	}
	// Plan/83: the DAG's tool runs get the same start/done pair
	// as the discovery runner (argv + exit code + ms).
	start := time.Now()
	cmd.WaitDelay = 5 * time.Second
	events.Emit(events.ToolStart(argv))
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	// Lane C toolwatch + zombie fix: tree lifetime via
	// procguard (ctx cancel kills the tree, Close reaps
	// daemon grandchildren); watcher judges soft extension
	// / stall on output+file+CPU evidence. Partial output
	// is returned with ErrToolWatchKill so runners parse
	// the harvest instead of discarding it.
	soft := r.toolTimeout
	if v, ok := ctx.Value(softTimeoutKey{}).(time.Duration); ok && v > 0 {
		soft = v
	}
	stdoutW := &toolwatch.CountingWriter{}
	stderrW := &toolwatch.CountingWriter{}
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW
	guard := procguard.PrepareContext(cmd)
	var childPID atomic.Int64
	stopWatch := toolwatch.Watch(ctx, cancel, toolwatch.Profile{
		Tool: name, Argv: argv, Soft: soft,
	}, func() toolwatch.Sample {
		return toolwatch.Sample{
			Bytes:     stdoutW.Total() + stderrW.Total(),
			CPUMillis: toolwatch.CPUMillis(int(childPID.Load())),
		}
	})
	var err error
	if startErr := cmd.Start(); startErr != nil {
		err = startErr
	} else {
		childPID.Store(int64(cmd.Process.Pid))
		_ = guard.Attach()
		err = cmd.Wait()
	}
	_ = guard.Close()
	verdict := stopWatch()
	out := stdoutW.Bytes()
	exit := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exit = ee.ExitCode()
		} else {
			exit = -1
		}
	}
	ms := time.Since(start).Milliseconds()
	stderr := stderrW.String()
	note := fmt.Sprintf("%s: %d byte(s) output", name, len(out))
	if verdict.Killed() {
		note = fmt.Sprintf("%s %s after %s (soft %s, extensions %d; %s) - partial output kept",
			name, verdict.Reason, verdict.Elapsed.Round(time.Second), soft, verdict.Extensions, verdict.Signals)
		parsed := 0
		for _, line := range strings.Split(string(out), "\n") {
			if strings.TrimSpace(line) != "" {
				parsed++
			}
		}
		events.Emit(events.ToolPartial(name, verdict.Reason, len(out), parsed))
	}
	// Lane A: degraded only when stdout AND stderr are 0.
	if core.DegradedEmpty(exit, len(out), len(stderr), 0, 0, 0, false) {
		note += " (DEGRADED-EMPTY: not proof of a clean scan)"
	}
	events.Emit(events.ToolDone(argv, exit, ms, note))
	// Session-book runner tee via the shared journal helper
	// (sensitive-output suppression + degraded-empty labelling).
	{
		errStr := ""
		if err != nil {
			errStr = err.Error()
		}
		core.JournalToolRun(name, argv, exit, ms, out, []byte(stderr), errStr)
		if lease != nil {
			core.ReportSubprocessOutcome(leaseHosts, string(out)+" "+stderr)
			core.AddToolRequestsEstimate(int64(lease.Rate) * ms / 1000)
		}
	}
	if verdict.Killed() {
		return out, fmt.Errorf("%w: %s", ErrToolWatchKill, note)
	}
	if err != nil {
		if len(out) > 0 {
			return out, fmt.Errorf("tool %s exited with error: %w", name, err)
		}
		return out, fmt.Errorf("tool %s failed: %w", name, err)
	}
	return out, nil
}

// watchKillWithOutput reports a toolwatch kill whose partial
// output should still be parsed (partial harvest), not
// discarded by the runner's error return.
func watchKillWithOutput(out []byte, err error) bool {
	return err != nil && len(out) > 0 && errors.Is(err, ErrToolWatchKill)
}

// runToolVersion runs a version probe capturing stdout AND
// stderr combined (tools-run lane D): amass v4 prints "v4.2.0"
// to stderr with empty stdout, so the stdout-only runTool made
// AmassMajorVersion read 0 and the enum scan never dispatched.
// versionProbeCache: binary path+mtime+size -> combined
// probe output (Lane C; discovery has the twin cache).
var versionProbeCache sync.Map

func (r *runnerEnv) runToolVersion(ctx context.Context, name string, args ...string) ([]byte, error) {
	path, _, ok := tools.Resolve(name)
	if !ok {
		return nil, fmt.Errorf("%w: %s (%s)", ErrToolNotFound, name, tools.MissingNote())
	}
	key := path + "|" + strings.Join(args, " ")
	if st, err := os.Stat(path); err == nil {
		key = fmt.Sprintf("%s|%d|%d|%s", path, st.ModTime().UnixNano(), st.Size(), strings.Join(args, " "))
	}
	if cached, ok := versionProbeCache.Load(key); ok {
		return cached.([]byte), nil
	}
	pctx, pcancel := context.WithTimeout(ctx, 30*time.Second)
	defer pcancel()
	cmd := exec.CommandContext(pctx, path, args...)
	cmd.WaitDelay = 5 * time.Second
	// Lane C: tree-guarded combined probe, and NO journal
	// row -- a probe is not a scan; journaling it inflated
	// tool-run accounting (kind=probe, kept out entirely).
	out, err := procguard.CombinedOutput(cmd)
	if len(out) > 0 {
		versionProbeCache.Store(key, out)
	}
	if err != nil && len(out) == 0 {
		return out, fmt.Errorf("tool %s version probe failed: %w", name, err)
	}
	return out, nil
}

// subfinder: subfinder -d <target> -silent -json
func (r *runnerEnv) subfinder(ctx context.Context, st *State) (*StepOutput, error) {
	if isLoopbackOrPrivateHost(st.Target) {
		return nil, fmt.Errorf("subfinder skipped: %s is a loopback/private host — no subdomains to enumerate for an IP", st.Target)
	}
	args, sel := r.strategyArgs(st, "subfinder", "-d", st.Target, "-silent", "-json", "-rl", fmt.Sprint(r.rate()), "-timeout", "15", "-max-time", "3", "-duc")
	out, err := r.runTool(ctx, "subfinder", "", args...)
	if err != nil && !watchKillWithOutput(out, err) {
		return nil, err
	}
	names, perr := discovery.ParseSubfinderJSONL(out)
	if perr != nil {
		return nil, fmt.Errorf("subfinder output unparsable: %w", perr)
	}
	names, dropped := r.ingestHosts(append([]string{st.Target}, names...))
	return r.finishStep(&StepOutput{Count: len(names), Subdomains: names,
		Note: fmt.Sprintf("subfinder: %d subdomain(s) incl. seed target (%d out-of-scope dropped at ingest)", len(names), dropped)}, sel, 1), nil
}

// amass v5: `amass enum -d <target>` (passive default; engine +
// asset DB, prints no names) then `amass subs -d <target> -names`
// readback. Parsing enum stdout was the v4 shape and silently
// yields 0 names on v5 (research lane A S6). -active touches the
// target and stays approve-gated out of the default argv. subs
// may return stale-DB names; the DAG scope-filters downstream.
func (r *runnerEnv) amass(ctx context.Context, st *State) (*StepOutput, error) {
	if isLoopbackOrPrivateHost(st.Target) {
		return nil, fmt.Errorf("amass skipped: %s is a loopback/private host — no subdomains to enumerate for an IP", st.Target)
	}
	// Version gate: installed amass verified v4.2.0 live
	// 16 Dec 2026 while catalog package is v5; pick the
	// shape matching the binary, BLOCKED on unknown major.
	vout, err := r.runToolVersion(ctx, "amass", "-version")
	if err != nil {
		return nil, err
	}
	major := discovery.AmassMajorVersion(string(vout))
	if major == 0 {
		return nil, fmt.Errorf("BLOCKED:amass-version could not parse major from version output %q; enum not dispatched", strings.TrimSpace(string(vout)))
	}
	var out []byte
	var sel *strategy.Selection
	switch major {
	case 4:
		args, s2 := r.strategyArgs(st, "amass", discovery.AmassV4EnumArgs(st.Target)...)
		sel = s2
		out, err = r.runTool(ctx, "amass", "", args...)
	case 5:
		args, s2 := r.strategyArgs(st, "amass", "enum", "-d", st.Target)
		sel = s2
		if _, err = r.runTool(ctx, "amass", "", args...); err == nil {
			out, err = r.runTool(ctx, "amass", "", "subs", "-d", st.Target, "-names")
		}
	default:
		return nil, fmt.Errorf("BLOCKED:amass-version unsupported major %d", major)
	}
	if err != nil {
		return nil, err
	}
	names, dropped := r.ingestHosts(append([]string{st.Target}, splitLines(out)...))
	return r.finishStep(&StepOutput{Count: len(names), Subdomains: names,
		Note: fmt.Sprintf("amass: %d subdomain(s) incl. seed target (%d out-of-scope dropped at ingest)", len(names), dropped)}, sel, 1), nil
}

// assetfinder: assetfinder --subs-only <target>
func (r *runnerEnv) assetfinder(ctx context.Context, st *State) (*StepOutput, error) {
	if isLoopbackOrPrivateHost(st.Target) {
		return nil, fmt.Errorf("assetfinder skipped: %s is a loopback/private host — no subdomains to enumerate for an IP", st.Target)
	}
	args, sel := r.strategyArgs(st, "assetfinder", "--subs-only", st.Target)
	out, err := r.runTool(ctx, "assetfinder", "", args...)
	if err != nil && !watchKillWithOutput(out, err) {
		return nil, err
	}
	names, dropped := r.ingestHosts(append([]string{st.Target}, splitLines(out)...))
	return r.finishStep(&StepOutput{Count: len(names), Subdomains: names,
		Note: fmt.Sprintf("assetfinder: %d subdomain(s) incl. seed target (%d out-of-scope dropped at ingest)", len(names), dropped)}, sel, 1), nil
}

// seedTarget is the last-resort subdomain fallback, mirroring
// discovery.RunSubdomains: the target itself is always recorded
// as the seed subdomain. Count 1, honestly labelled — the run
// continues on the target alone, and the log says so.
func (r *runnerEnv) seedTarget(_ context.Context, st *State) (*StepOutput, error) {
	return &StepOutput{Count: 1, Subdomains: []string{st.Target},
		Note: "no subdomain tool available — seed target only (subfinder/amass/assetfinder all missing or failed)"}, nil
}

// httpx: subdomain list on stdin, -silent -json
func (r *runnerEnv) httpx(ctx context.Context, st *State) (*StepOutput, error) {
	probe, _ := r.ingestHosts(st.Subdomains) // never dispatch OOS to httpx
	in := strings.Join(probe, "\n")
	args, sel := r.strategyArgs(st, "httpx", discovery.HttpxArgs(r.rate())...)
	out, err := r.runTool(ctx, "httpx", in, args...)
	if err != nil && !watchKillWithOutput(out, err) {
		return nil, err
	}
	recs, perr := discovery.ParseHttpxJSONL(out)
	if perr != nil {
		return nil, fmt.Errorf("httpx output unparsable: %w", perr)
	}
	live, dropped := r.ingestHosts(liveHostsFromHttpx(recs))
	return r.finishStep(&StepOutput{Count: len(live), LiveHosts: live,
		Note: fmt.Sprintf("httpx: %d live host(s) of %d in-scope subdomain(s) (%d out-of-scope dropped at ingest)", len(live), len(probe), dropped)}, sel, 0), nil
}

// builtinProbe is the in-process live-host fallback: one GET per
// subdomain through the Scope Guard (or a plain client when no
// scope is configured), 5 req/sec max, same-host only. A host
// counts live only on a real HTTP response — never on a TCP
// connect, which the VM egress proxy would fake (plan/29).
func (r *runnerEnv) builtinProbe(ctx context.Context, st *State) (*StepOutput, error) {
	var live []string
	for _, host := range st.Subdomains {
		if !r.hostAllowed(host) {
			continue
		}
		u := r.urlForHost(host)
		if _, err := r.fetch(ctx, u); err != nil {
			continue
		}
		live = append(live, host)
	}
	if len(live) == 0 {
		return &StepOutput{Count: 0, Note: "builtin probe: 0 live hosts (no HTTP response from any subdomain)"}, nil
	}
	return &StepOutput{Count: len(live), LiveHosts: live,
		Note: fmt.Sprintf("builtin probe: %d live host(s) (in-process HTTP GET, scope-checked)", len(live))}, nil
}

// naabu: naabu -host <target> -top-ports 100 -rate 5 (wave9 rate budget) -silent -json
func (r *runnerEnv) naabu(ctx context.Context, st *State) (*StepOutput, error) {
	args, sel := r.strategyArgs(st, "naabu", discovery.NaabuArgs(st.Target, r.rate())...)
	out, err := r.runTool(ctx, "naabu", "", args...)
	if err != nil && !watchKillWithOutput(out, err) {
		return nil, err
	}
	parsed, perr := discovery.ParseNaabuJSON(out)
	if perr != nil {
		return nil, fmt.Errorf("naabu output unparsable: %w", perr)
	}
	return r.finishStep(portsOutput(parsed, "naabu", len(parsed)), sel, 0), nil
}

// nmap: nmap -Pn -sV -oX - --top-ports 20 --max-rate 5 <target> (XML contract; grepable is fallback parse only)
func (r *runnerEnv) nmap(ctx context.Context, st *State) (*StepOutput, error) {
	args, sel := r.strategyArgs(st, "nmap", "--unprivileged", "-Pn", "-sV", "--version-light", "-oX", "-", "--top-ports", "20", "--max-rate", fmt.Sprint(r.rate()), st.Target)
	out, err := r.runTool(ctx, "nmap", "", args...)
	if err != nil && !watchKillWithOutput(out, err) {
		return nil, err
	}
	parsed, perr := discovery.ParseNmapXML(out)
	if perr != nil || len(parsed) == 0 {
		parsed, perr = discovery.ParseNmapGrepable(out)
	}
	if perr != nil {
		return nil, fmt.Errorf("nmap output unparsable: %w", perr)
	}
	return r.finishStep(portsOutput(parsed, "nmap", len(parsed)), sel, 0), nil
}

func portsOutput(parsed []discovery.PortResult, tool string, n int) *StepOutput {
	rows := make([]PortRow, 0, len(parsed))
	for _, p := range parsed {
		rows = append(rows, PortRow{Host: p.Host, Port: p.Port, Service: p.Service, Source: tool})
	}
	return &StepOutput{Count: n, Ports: rows,
		Note: fmt.Sprintf("%s: %d open port(s). %s", tool, n, VMEgressCaveat)}
}

// katana: katana -u <base> -jsonl -silent -d 3. A 0-URL crawl is a
// REAL result (known on kuashal.tech) — the DAG treats Count 0 as
// empty and fires the fallback chain; katana is never retried for
// being empty.
func (r *runnerEnv) katana(ctx context.Context, st *State) (*StepOutput, error) {
	if r.cfg.ForceKatanaZero {
		return &StepOutput{Count: 0,
			Note: "katana: 0 URLs crawled (forced for demo — reproduces the known kuashal.tech JS-heavy behaviour)"}, nil
	}
	args, sel := r.strategyArgs(st, "katana", discovery.KatanaArgs(st.BaseURL, r.rate())...)
	out, err := r.runTool(ctx, "katana", "", args...)
	if err != nil && !watchKillWithOutput(out, err) {
		return nil, err
	}
	urls, perr := discovery.ParseKatanaJSONL(out)
	if perr != nil {
		return nil, fmt.Errorf("katana output unparsable: %w", perr)
	}
	// Wave9 + lane C: live in-scope hosts are crawl bases too
	// (scope check via hostAllowed; out-of-scope live hosts
	// skipped), crawled in hunt-priority order
	// (admin/dev/api/staging first) so a step timeout cannot
	// starve high-value hosts behind alphabetical/apex order.
	liveHosts := append([]string{}, st.LiveHosts...)
	sort.SliceStable(liveHosts, func(i, j int) bool {
		pi, _ := discovery.HostPriority(discovery.HostAsset{Name: liveHosts[i], Live: true})
		pj, _ := discovery.HostPriority(discovery.HostAsset{Name: liveHosts[j], Live: true})
		if pi != pj {
			return pi > pj
		}
		return liveHosts[i] < liveHosts[j]
	})
	crawledHosts := 1
	for _, host := range liveHosts {
		if host == st.Target || !r.hostAllowed(host) {
			continue
		}
		bargs, _ := r.strategyArgs(st, "katana", discovery.KatanaArgs(r.urlForHost(host), r.rate())...)
		bout, berr := r.runTool(ctx, "katana", "", bargs...)
		if berr != nil && !watchKillWithOutput(bout, berr) {
			continue
		}
		crawledHosts++
		if burls, bperr := discovery.ParseKatanaJSONL(bout); bperr == nil {
			urls = dedupeAppend(urls, burls...)
		}
	}
	urls, dropped := r.ingestURLs(urls)
	return r.finishStep(&StepOutput{Count: len(urls), URLs: urls,
		Note: fmt.Sprintf("katana: %d URL(s) crawled across %d live in-scope host(s) in priority order (%d out-of-scope dropped at ingest)", len(urls), crawledHosts, dropped)}, sel, 0), nil
}

// isLoopbackOrPrivateHost reports whether host is a loopback or
// private-network address (127.0.0.0/8, ::1, RFC1918, or the name
// "localhost", with an optional :port suffix stripped). Public
// archive tools (gau, waybackurls) query internet archives that
// hold URLs only for public hosts — for such a target they can
// never return a URL, and on a slow network each burns its whole
// step budget before the fallback that CAN help (js-chunk-parse)
// gets a turn. Skipping them is not a test shortcut: the same
// skip applies to every real run against a twin, a staging host,
// or any private address.
func isLoopbackOrPrivateHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if i := strings.LastIndex(h, ":"); i >= 0 {
		if cand := h[:i]; cand != "" && !strings.Contains(cand, ":") {
			h = cand
		}
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

// gau: target on stdin, URL list out.
func (r *runnerEnv) gau(ctx context.Context, st *State) (*StepOutput, error) {
	if isLoopbackOrPrivateHost(st.Target) {
		return nil, fmt.Errorf("gau skipped: %s is a loopback/private host — public archives hold no URLs for it", st.Target)
	}
	args, sel := r.strategyArgs(st, "gau", "--subs", "--threads", "1", "--timeout", "15", "--retries", "1") // batch09: vendor timeout 45/retries unbounded-ish; passive archive APIs
	out, err := r.runTool(ctx, "gau", st.Target, args...)
	if err != nil && !watchKillWithOutput(out, err) {
		return nil, err
	}
	urls := r.filterScopeURLs(splitLines(out), st)
	note := fmt.Sprintf("gau: %d in-scope URL(s)", len(urls))
	if len(urls) > 5000 { // batch09: archive flood cap, named
		note += fmt.Sprintf(" (capped at 5000 of %d)", len(urls))
		urls = urls[:5000]
	}
	return r.finishStep(&StepOutput{Count: len(urls), URLs: urls, Note: note}, sel, 0), nil
}

// waybackurls: target on stdin, URL list out.
func (r *runnerEnv) waybackurls(ctx context.Context, st *State) (*StepOutput, error) {
	if isLoopbackOrPrivateHost(st.Target) {
		return nil, fmt.Errorf("waybackurls skipped: %s is a loopback/private host — public archives hold no URLs for it", st.Target)
	}
	args, sel := r.strategyArgs(st, "waybackurls")
	out, err := r.runTool(ctx, "waybackurls", st.Target, args...)
	if err != nil && !watchKillWithOutput(out, err) {
		return nil, err
	}
	urls := r.filterScopeURLs(splitLines(out), st)
	note := fmt.Sprintf("waybackurls: %d in-scope URL(s)", len(urls))
	if len(urls) > 5000 { // batch09: archive flood cap, named
		note += fmt.Sprintf(" (capped at 5000 of %d)", len(urls))
		urls = urls[:5000]
	}
	return r.finishStep(&StepOutput{Count: len(urls), URLs: urls, Note: note}, sel, 0), nil
}

var scriptSrcRe = regexp.MustCompile(`(?i)<script[^>]+src\s*=\s*["']([^"']+)["']`)

// jsChunkFallback is the fallback that saves the kuashal.tech
// case: fetch the homepage, collect same-host <script src> JS
// chunks (plus Config.JSChunkURLs, the demo/twin hook), fetch each
// chunk whole, and extract API URLs + app routes with the same
// parsers discovery.RunDeepJS uses. Only same-host URLs are
// fetched or emitted; routes are kept as candidates only when
// they resolve against a live host (no live verification here —
// the endpoints step records them, hunters probe them).
func (r *runnerEnv) jsChunkFallback(ctx context.Context, st *State) (*StepOutput, error) {
	chunkURLs := map[string]bool{}
	for _, u := range r.cfg.JSChunkURLs {
		chunkURLs[u] = true
	}
	if body, err := r.fetch(ctx, st.BaseURL+"/"); err == nil {
		for _, m := range scriptSrcRe.FindAllStringSubmatch(body, -1) {
			if u := resolveURL(st.BaseURL+"/", m[1]); u != "" && sameHost(u, st) {
				chunkURLs[u] = true
			}
		}
	}
	var urls []string
	chunksFetched := 0
	for u := range chunkURLs {
		body, err := r.fetch(ctx, u)
		if err != nil {
			continue
		}
		chunksFetched++
		for _, api := range discovery.ExtractJSAPIs(body, u) {
			if sameHost(api, st) {
				urls = append(urls, api)
			}
		}
		for _, p := range discovery.ExtractJSRoutes(body) {
			urls = append(urls, st.BaseURL+p)
		}
		for _, route := range discovery.ExtractAPIRoutes(body) {
			if route.Path != "" {
				urls = append(urls, st.BaseURL+route.Path)
			}
		}
	}
	urls = dedupeAppend(nil, urls...)
	// The homepage itself is always a URL the crawl produced.
	urls = dedupeAppend([]string{st.BaseURL + "/"}, urls...)
	// Plan/64: the chunk inventory is a first-class artifact — the
	// secret scanners (jsluice/jsleak/jsubfinder) and the
	// correlation layer read js-inventory.json, not crawl logs.
	var chunks []string
	for u := range chunkURLs {
		chunks = append(chunks, u)
	}
	sort.Strings(chunks)
	return &StepOutput{Count: len(urls), URLs: urls, JSChunks: chunks,
		Note: fmt.Sprintf("js-chunk-parse: %d chunk(s) fetched, %d URL(s) extracted (katana-0 fallback)", chunksFetched, len(urls))}, nil
}

// endpoints merges the crawl URLs into the inventory. The base URL
// is always endpoint 1; every other URL must be same-host (scope)
// or it is dropped and the drop is noted. Plan/64: when the crawl
// produced 0 URLs the merge yields 0 — it does NOT invent the base
// URL as an endpoint — so the ffuf/gobuster fallback chain fires.
func (r *runnerEnv) endpoints(_ context.Context, st *State) (*StepOutput, error) {
	if len(st.URLs) == 0 {
		return &StepOutput{Count: 0,
			Note: "endpoints: 0 crawled URLs — nothing to merge, trying ffuf/gobuster fallbacks"}, nil
	}
	var eps []string
	dropped := 0
	for _, u := range st.URLs {
		// Wave9: in-scope subdomain URLs are hunt surface,
		// not drops. hostAllowed applies scope/wildcard.
		if urlHostAllowed(u, r) { // live-host list never widens scope
			eps = append(eps, u)
		} else {
			dropped++
		}
	}
	eps = dedupeAppend([]string{st.BaseURL + "/"}, eps...)
	note := fmt.Sprintf("endpoints: %d in-scope from %d crawled URL(s)", len(eps), len(st.URLs))
	if dropped > 0 {
		note += fmt.Sprintf(" (%d out-of-scope URL(s) dropped, not probed)", dropped)
	}
	return &StepOutput{Count: len(eps), Endpoints: eps, Note: note}, nil
}

// targettype is the plan/68 strategy step: classify the target
// from the discovered structure (endpoints, fingerprint, headers,
// JS chunks) and emit the machine-readable hunt plan. Pure
// function over State — no network, no tools, no payloads — so it
// cannot error: even a thin discovery yields an "unknown" plan
// with the reason, never a failure. The plan is advisory only.
func (r *runnerEnv) targettype(_ context.Context, st *State) (*StepOutput, error) {
	in := targettype.Input{Target: st.Target, Fingerprint: st.Fingerprint, Headers: st.Headers, JSChunks: st.JSChunks}
	for _, raw := range st.Endpoints {
		_, path := splitHostPath(raw)
		in.Endpoints = append(in.Endpoints, targettype.EndpointInput{Path: path, URL: raw})
	}
	plan := targettype.BuildPlan(in)
	return &StepOutput{Count: len(plan.HunterOrder), TargetTypePlan: plan,
		Note: fmt.Sprintf("targettype: %s (%s) — %s", plan.Class, plan.Confidence, plan.Reason)}, nil
}

// webanalyze: webanalyze -host <base> -silent
// WebanalyzeArgs builds the webanalyze argv (batch08):
// -search=false (vendor default true searches same-base-
// domain URLs -- scope widening), -worker 1 (default 4),
// -crawl 0, -output json. -apps is added when a definitions
// file was resolved.
func WebanalyzeArgs(base, appsFile string) []string {
	argv := []string{"-host", base, "-silent", "-output", "json",
		"-search=false", "-worker", "1", "-crawl", "0"}
	if appsFile != "" {
		argv = append(argv, "-apps", appsFile)
	}
	return argv
}

// webanalyzeAppsFile resolves technologies.json via the tools
// package (beside the resolved binary first, where install
// provisions it; then bundled dir/cwd/home). The old local copy
// never looked beside the binary, so a provisioned file was
// invisible and every run BLOCKED (lane FLOW-ARGV). Missing
// file = named BLOCKED skip, never 0 tech.
func webanalyzeAppsFile() string {
	return tools.WebanalyzeAppsFile()
}

func (r *runnerEnv) webanalyze(ctx context.Context, st *State) (*StepOutput, error) {
	apps := webanalyzeAppsFile()
	args, sel := r.strategyArgs(st, "webanalyze", WebanalyzeArgs(st.BaseURL, apps)...)
	if apps == "" {
		return r.finishStep(&StepOutput{Count: 0, Note: "webanalyze: BLOCKED:dep-missing technologies.json not found (run `webanalyze -update` beside the binary) — never 0 tech claimed"}, sel, 0), nil
	}
	out, err := r.runTool(ctx, "webanalyze", "", args...)
	if err != nil && !watchKillWithOutput(out, err) {
		return nil, err
	}
	fp := map[string]string{"webanalyze": strings.TrimSpace(string(out))}
	if len(fp["webanalyze"]) == 0 {
		return r.finishStep(&StepOutput{Count: 0, Note: "webanalyze: no technologies detected"}, sel, 0), nil
	}
	return r.finishStep(&StepOutput{Count: 1, Fingerprint: fp, Note: "webanalyze: technologies detected"}, sel, 0), nil
}

// httpxTechDetect: httpx -td on the live hosts (tech detection).
func (r *runnerEnv) httpxTechDetect(ctx context.Context, st *State) (*StepOutput, error) {
	in := strings.Join(st.LiveHosts, "\n")
	args, sel := r.strategyArgs(st, "httpx", "-silent", "-json", "-td", "-rl", fmt.Sprint(r.rate()), "-t", "10", "-duc", "-timeout", "10", "-retries", "1")
	out, err := r.runTool(ctx, "httpx", in, args...)
	if err != nil && !watchKillWithOutput(out, err) {
		return nil, err
	}
	recs, perr := discovery.ParseHttpxJSONL(out)
	if perr != nil {
		return nil, fmt.Errorf("httpx -td output unparsable: %w", perr)
	}
	fp := map[string]string{}
	for _, rec := range recs {
		if len(rec.Tech) > 0 {
			fp[rec.Host] = strings.Join(rec.Tech, ", ")
		}
	}
	if len(fp) == 0 {
		return r.finishStep(&StepOutput{Count: 0, Note: "httpx -td: no technologies detected"}, sel, 0), nil
	}
	return r.finishStep(&StepOutput{Count: len(fp), Fingerprint: fp, Note: "httpx -td: technologies detected"}, sel, 0), nil
}

// builtinHeaders: GET the base URL, record Server / X-Powered-By /
// X-Frame-Options etc. as fingerprint evidence. Advisory only.
// Plan/64: also returns the full header set as StepOutput.Headers
// (host -> "Header: value, ...") so the correlation layer can see
// missing security headers and Server leaks without re-fetching.
func (r *runnerEnv) builtinHeaders(ctx context.Context, st *State) (*StepOutput, error) {
	resp, err := r.fetchRaw(ctx, st.BaseURL+"/")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	fp := map[string]string{}
	var hdrParts []string
	for _, h := range []string{"Server", "X-Powered-By", "X-Frame-Options", "Content-Type", "Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options"} {
		if v := resp.Header.Get(h); v != "" {
			fp[h] = v
			hdrParts = append(hdrParts, h+": "+v)
		}
	}
	if len(fp) == 0 {
		return &StepOutput{Count: 0, Note: "builtin headers: no fingerprint headers present"}, nil
	}
	headers := map[string]string{st.BaseURL: strings.Join(hdrParts, ", ")}
	return &StepOutput{Count: len(fp), Fingerprint: fp, Headers: headers, Note: "builtin headers: fingerprint from response headers"}, nil
}

// commonPaths is the small built-in wordlist the ffuf/gobuster
// endpoints fallbacks fuzz with. Deliberately tiny and generic —
// robots/sitemap, well-known files, api/admin/login — so the
// fallback is a bounded probe, not a brute-force scan.
var commonPaths = []string{
	"robots.txt", "sitemap.xml", ".well-known/security.txt",
	"api", "api/v1", "api/v1/users", "api/v1/users/me",
	"admin", "login", "forgot-password", "graphql",
	".git/HEAD", "favicon.ico", "manifest.json",
}

// ffufFallback runs the REAL ffuf binary (stdin wordlist, -w -)
// over the common-path list against the base URL. Only responses
// 200/301/302/403 count as found endpoints. It runs only as an
// endpoints-step fallback, i.e. only when the crawl produced 0
// URLs — so it never adds load to a run that already has endpoints.
//
// Brain v2 Phase B: when the DAG has a strategy engine
// (cfg.Strategy != nil), the fallback asks the engine for an
// ffuf strategy (budget 3, deterministic seed) and builds the
// argv from the selected strategy's Picks (wordlist, extensions,
// status-match, recursion, filter, method). The selection +
// outcome are recorded in the StepOutput's StrategySelections
// (merged into State, written to strategy.json) and in
// strategy_history. When the engine is nil the fixed argv below
// runs (old behaviour, byte-for-byte).
func (r *runnerEnv) ffufFallback(ctx context.Context, st *State) (*StepOutput, error) {
	args, stdin, sel := r.ffufStrategyArgs(st)
	out, err := r.runTool(ctx, "ffuf", stdin, args...)
	if err != nil && !watchKillWithOutput(out, err) {
		return nil, err
	}
	var eps []string
	for _, line := range splitLines(out) {
		p := strings.TrimSpace(line)
		if p == "" {
			continue
		}
		eps = append(eps, st.BaseURL+"/"+p)
	}
	eps = dedupeAppend([]string{st.BaseURL + "/"}, eps...)
	out0 := &StepOutput{Count: len(eps), Endpoints: eps,
		Note: fmt.Sprintf("ffuf: %d endpoint(s) from common-path probe", len(eps))}
	if sel != nil {
		// Outcome: eps always holds the base URL, so >1 means
		// ffuf found endpoints (the strategy was productive).
		if len(eps) > 1 {
			sel.Outcome = store.StrategyProductive
		} else {
			sel.Outcome = store.StrategyEmpty
		}
		out0.StrategySelections = []strategy.Selection{*sel}
		// Record the outcome in strategy_history (best-effort:
		// a missing/unusable store never fails the run).
		r.recordStrategyOutcome(*sel, r.sharedStore())
	}
	return out0, nil
}

// emitStrategySelected emits the strategy_selected event for
// one engine selection (Brain v2 Phase C, C4, §7.1) — the DAG
// twin of main.go's emitStrategySelected (the two packages
// cannot share the helper). budgetUsed is ctx.Index+1; a zero
// ctx.Budget reads as the engine default (3).
func emitStrategySelected(s strategy.Strategy, ctx strategy.InvocationContext) {
	budget := ctx.Budget
	if budget <= 0 {
		budget = strategy.DefaultStrategyBudget
	}
	events.Emit(events.StrategySelected(ctx.Tool, s.Variants, s.Seed, ctx.Index+1, budget, s.HistorySource))
}

// strategyArgs is the shared H2 helper (Brain v2 Phase C C2,
// DESIGN.md §4.2): it generalises ffufStrategyArgs to every DAG
// step runner. It Selects via r.cfg.Strategy (already on the
// runnerEnv, Phase B), merges the strategy's argv fragments into
// the runner's base args, and returns both (the Selection carries
// the Strategy + InvocationContext, for the outcome recording).
// Without an engine it returns the base args unchanged and a nil
// Selection (the §4.5 fallback, byte-identical). An engine error
// or an exhausted budget falls back to the base args — never fail
// the step on a strategy error. The DAG runs before the
// targettype step, so there is no classification yet: the
// strategy is selected with target type "unknown" (seed-driven,
// no target-type bias), the same rule ffuf uses. Index is 0:
// each step runner is called once per DAG run (a fallback-chain
// runner once per chain); the 5 H2∩H3 tools get their DAG-path
// budget here and a separate discovery-path budget in H3.
func (r *runnerEnv) strategyArgs(st *State, tool string, baseArgs ...string) (args []string, sel *strategy.Selection) {
	args = append([]string{}, baseArgs...)
	if r.cfg.Strategy == nil {
		return args, nil
	}
	ictx := strategy.InvocationContext{
		Tool: tool, Phase: "discover", Target: st.Target,
		TargetType: "unknown", RunID: r.cfg.RunID, Index: 0,
		Budget: r.cfg.Strategy.Budget,
	}
	s, err := r.cfg.Strategy.SelectWithinBudget(tool, ictx)
	if err != nil || s == nil {
		return args, nil
	}
	// Brain v2 Phase C (C4, §7.1): the selection event, at
	// Select time (the H2 helper is the DAG's single Select
	// funnel, so one emit covers all 12 step runners).
	emitStrategySelected(*s, ictx)
	return mergeStrategyArgs(args, s.Fragments), &strategy.Selection{Strategy: *s, Context: ictx}
}

// mergeStrategyArgs merges a strategy's argv fragments into a
// DAG runner's base args. The STRATEGY wins a flag collision
// (its value replaces the base value — the base is the fallback
// default, the strategy is the point of the selection; the
// Phase B nuclei rule, where the strategy severity wins over the
// aggressive default). Rules, in order:
//   - a bare (non-flag) fragment token is dropped: fragment bare
//     tokens are subcommand/mode words the runner already sets
//     (amass enum/intel/viz, gobuster dir/dns/vhost/fuzz — the
//     runner's mode is fixed by what it parses; appending a
//     second mode word would corrupt the invocation);
//   - "-json"/"--json" fragments are dropped: the DAG runners
//     parse plain-text output (gau's --json would change its
//     lines to JSON objects the line parser drops — a silent
//     0-result step, not a strategy);
//   - a token carrying an unresolved placeholder ("{") or the
//     placeholder OAST host (oast.example) is dropped with its
//     preceding flag (never probe a literal example host);
//   - a "-w <file>" pair whose file cannot be resolved is
//     dropped (the ffuf Phase B rule — the runner keeps its own
//     wordlist instead of passing a path the binary fails on).
//
// flagKey normalises a flag token for collision comparison: the
// token up to "=" (same rule as strategy.flagKey — a base
// "--technique=BEUSTQ" and a "--technique" fragment collide).
func flagKey(tok string) string {
	if i := strings.Index(tok, "="); i >= 0 {
		return tok[:i]
	}
	return tok
}

func atoiSafe(v string) int {
	n := 0
	for _, ch := range v {
		if ch < '0' || ch > '9' {
			return 0
		}
		n = n*10 + int(ch-'0')
	}
	return n
}

func mergeStrategyArgs(base, frags []string) []string {
	out := append([]string{}, base...)
	// flag name -> index of its value token in out (-1 = boolean
	// flag, no value). flagTok records "--flag=value" tokens
	// (the value rides in the token itself). Only flags already
	// in base can collide.
	flagVal := map[string]int{}
	flagTok := map[string]int{}
	for i := 0; i < len(out); i++ {
		tok := out[i]
		if !strings.HasPrefix(tok, "-") {
			continue
		}
		key := flagKey(tok)
		if strings.Contains(tok, "=") {
			flagTok[key] = i
			flagVal[key] = -1
			continue
		}
		if i+1 < len(out) && (!strings.HasPrefix(out[i+1], "-") || out[i+1] == "-") {
			flagVal[key] = i + 1
		} else {
			flagVal[key] = -1
		}
	}
	for i := 0; i < len(frags); i++ {
		tok := frags[i]
		if !strings.HasPrefix(tok, "-") {
			continue // bare mode word — runner already sets it
		}
		if tok == "-json" || tok == "--json" {
			continue // output-format flag — plain-text parser
		}
		if strings.Contains(tok, "{") {
			continue
		}
		if strings.Contains(tok, "oast.example") {
			if len(out) > 0 && strings.HasPrefix(out[len(out)-1], "-") {
				out = out[:len(out)-1]
			}
			continue
		}
		val := ""
		hasVal := false
		if i+1 < len(frags) && (!strings.HasPrefix(frags[i+1], "-") || frags[i+1] == "-") {
			val, hasVal = frags[i+1], true
		}
		// Flow P0.1/P0.2: strategy fragments must never widen
		// scope or raise rate/concurrency past the runner's
		// scope-budget argv. Widening flags are dropped outright;
		// rate/scope/concurrency flags keep the base value
		// (strategy wins only ordinary flags).
		key0 := flagKey(tok)
		eqVal := ""
		if j := strings.Index(tok, "="); j >= 0 {
			eqVal = tok[j+1:]
		}
		effVal := val
		if eqVal != "" {
			effVal = eqVal
		}
		switch key0 {
		case "-intensive", "-aff", "--automatic-form-fill", "-do", "--display-out-scope":
			if hasVal {
				i++
			}
			continue
		case "-fs", "--field-scope":
			if effVal != "fqdn" {
				if hasVal {
					i++
				}
				continue
			}
		case "-rl", "--rate-limit", "-rate", "--rate", "--max-rate", "--ratelimit",
			"-c", "--concurrency", "-t", "--threads", "-p", "--parallelism",
			"-x", "--max-connection-per-host", "-j", "--max-parallel-hosts":
			if vi, inBase := flagVal[key0]; inBase {
				// Downward variation is safe (slower than
				// budget); upward past the scope-budget base
				// value is dropped.
				baseN := 0
				if vi >= 0 && vi < len(out) {
					baseN = atoiSafe(out[vi])
				}
				if n := atoiSafe(effVal); n <= 0 || baseN <= 0 || n > baseN {
					if hasVal {
						i++
					}
					continue
				}
			}
			// Not in base: clamp fragment value to the global
			// ceiling (5/s, 2 threads/conns) instead of trusting it.
			clamp := "5"
			if key0 == "-c" || key0 == "--concurrency" || key0 == "-t" || key0 == "--threads" ||
				key0 == "-p" || key0 == "--parallelism" || key0 == "-x" || key0 == "--max-connection-per-host" ||
				key0 == "-j" || key0 == "--max-parallel-hosts" {
				clamp = "2"
			}
			if n := atoiSafe(effVal); n <= 0 || n > atoiSafe(clamp) {
				if eqVal != "" {
					tok = key0 + "=" + clamp
				} else if hasVal {
					val = clamp
					frags[i+1] = clamp
				}
			}
		}
		if tok == "-w" && hasVal && strategy.ResolveWordlist(val) == "" {
			i++
			continue
		}
		key := flagKey(tok)
		if vi, ok := flagVal[key]; ok {
			if ti, isEq := flagTok[key]; isEq {
				// Base carries "--flag=value": strategy wins
				// by rewriting the token (the fragment's own
				// "--flag=value", or "--flag=<fragment value>").
				if strings.Contains(tok, "=") {
					out[ti] = tok
				} else if hasVal {
					out[ti] = tok + "=" + val
				}
			} else if hasVal && vi >= 0 {
				out[vi] = val // strategy wins the collision
			}
			if hasVal {
				i++
			}
			continue
		}
		out = append(out, tok)
		if strings.Contains(tok, "=") {
			flagTok[key] = len(out) - 1
			flagVal[key] = -1
		} else if hasVal {
			out = append(out, val)
			flagVal[key] = len(out) - 1
			i++
		} else {
			flagVal[tok] = -1
		}
	}
	return out
}

// finishStep attaches a strategy selection to a step output and
// records its outcome. baseline is the Count the step produces
// without the tool finding anything (0 for most steps; 1 for
// the seed-inclusive runners — subfinder/amass/assetfinder
// always carry the seed target, gobuster/ffuf always carry the
// base URL — the Phase B ffuf rule: confirmed only past the
// baseline). sel nil = no strategy (baseline argv); the output
// is returned unchanged. The outcome is recorded in
// strategy_history via the engine's shared store when one is
// available (DESIGN.md §5.5), else a fresh store is opened.
func (r *runnerEnv) finishStep(out *StepOutput, sel *strategy.Selection, baseline int) *StepOutput {
	if sel == nil || out == nil {
		return out
	}
	// Lane A outcome truth: DAG surface is productive, never
	// confirmed (confirmation is validate's signal). A
	// DEGRADED-EMPTY note is degraded (neutral), a BLOCKED
	// note is skipped with its reason, OutcomeHint wins over
	// Count derivation. Reason always recorded beside it.
	switch {
	case out.OutcomeHint != "":
		sel.Outcome = out.OutcomeHint
	case out.Count > baseline:
		sel.Outcome = store.StrategyProductive
	case strings.Contains(out.Note, "DEGRADED-EMPTY"):
		sel.Outcome = store.StrategyDegraded
	case strings.Contains(out.Note, "BLOCKED"):
		sel.Outcome = store.StrategySkipped
	default:
		// Lane G: Count <= baseline with no degraded/blocked
		// note is NOT proof of empty. Earn it with an
		// empty-proof marker in the note, else degraded.
		sel.Outcome, out.Note = core.GateEmptyOutcome(store.StrategyEmpty, core.EmptyProof{}, out.Note)
	}
	sel.OutcomeReason = core.OutcomeReason(sel.Outcome, out.Note)
	out.StrategySelections = []strategy.Selection{*sel}
	r.recordStrategyOutcome(*sel, r.sharedStore())
	return out
}

// finishStepError (Lane A) records a runner error as an error
// outcome (learning-neutral) instead of dropping the selection
// from the audit: the returned output carries the selection so
// strategy.json shows the attempt and why it failed.
func (r *runnerEnv) finishStepError(sel *strategy.Selection, err error) *StepOutput {
	if sel == nil {
		return &StepOutput{Note: fmt.Sprint(err)}
	}
	sel.Outcome = store.StrategyError
	sel.OutcomeReason = core.OutcomeReason(store.StrategyError, fmt.Sprint(err))
	r.recordStrategyOutcome(*sel, r.sharedStore())
	return &StepOutput{Note: sel.OutcomeReason, StrategySelections: []strategy.Selection{*sel}}
}

// sharedStore returns the engine's history store when the DAG
// has an engine built on one (DESIGN.md §5.5), else nil (the
// recorder then opens a fresh store, as today).
func (r *runnerEnv) sharedStore() *store.Store {
	if r.cfg.Strategy == nil {
		return nil
	}
	return r.cfg.Strategy.Store()
}

// ffufStrategyArgs returns the ffuf argv + stdin for this
// fallback. Without an engine it is the fixed base argv
// (common-paths on stdin). With an engine it selects a strategy
// (budget 3) and maps the strategy's Picks to argv; the returned
// Selection is non-nil only when a strategy was selected. An
// engine error or an exhausted budget falls back to the fixed
// argv (never fail the step on a strategy error).
func (r *runnerEnv) ffufStrategyArgs(st *State) (args []string, stdin string, sel *strategy.Selection) {
	base := []string{"-u", st.BaseURL + "/FUZZ", "-w", "-", "-mc", "200,301,302,403", "-s", "-rate", fmt.Sprint(r.rate()), "-t", "2", "-ac", "-timeout", "5", "-noninteractive", "-maxtime", "300"} // batch09 pins, scope rate; NEXT23: no-engine/error fallback was the last unbounded ffuf argv (stdin-console wait class)
	stdin = strings.Join(commonPaths, "\n")
	if r.cfg.Strategy == nil {
		return base, stdin, nil
	}
	ictx := strategy.InvocationContext{
		Tool: "ffuf", Phase: "discover", Target: st.Target,
		// The Endpoints step runs BEFORE the TargetType step,
		// so no classification exists yet — the strategy is
		// selected with target type "unknown" (seed-driven, no
		// target-type bias). The plan's generic mapping applies
		// only when the engine has a plan for "unknown".
		TargetType: "unknown", RunID: r.cfg.RunID, Index: 0,
		Budget: r.cfg.Strategy.Budget,
	}
	s, err := r.cfg.Strategy.SelectWithinBudget("ffuf", ictx)
	if err != nil || s == nil {
		return base, stdin, nil
	}
	// Brain v2 Phase C (C4, §7.1): the selection event, at
	// Select time (the ffuf fallback selects directly, not
	// through strategyArgs, so it emits here).
	emitStrategySelected(*s, ictx)
	args, stdin = ffufArgvFromStrategyRate(st, s, r.rate())
	return args, stdin, &strategy.Selection{Strategy: *s, Context: ictx}
}

// ffufArgvFromStrategy maps a selected ffuf strategy to argv +
// stdin. Only profile-defined fragments are ever emitted (the
// profile loader validated them); an unresolvable wordlist
// falls back to stdin common-paths (current behaviour).
func ffufArgvFromStrategy(st *State, s *strategy.Strategy) (args []string, stdin string) {
	return ffufArgvFromStrategyRate(st, s, 5)
}

func ffufArgvFromStrategyRate(st *State, s *strategy.Strategy, rate int) (args []string, stdin string) {
	if rate <= 0 || rate > 5 {
		rate = 5
	}
	args = []string{"-u", st.BaseURL + "/FUZZ"}
	stdin = strings.Join(commonPaths, "\n")
	switch s.Picks["wordlist"] {
	case "S93", "S94":
		if path := resolveFFUFWordlist(s.Picks["wordlist"]); path != "" {
			args = append(args, "-w", path)
			stdin = ""
		} else {
			args = append(args, "-w", "-")
		}
	case "S92":
		// Profile-faithful when a common.txt exists; else the
		// built-in common-path list on stdin (the same words,
		// delivered without a file — no common.txt is bundled).
		if path := resolveFFUFWordlist("S92"); path != "" {
			args = append(args, "-w", path)
			stdin = ""
		} else {
			args = append(args, "-w", "-")
		}
	default: // Unknown value: stdin common-paths (safe default).
		args = append(args, "-w", "-")
	}
	switch s.Picks["extensions"] {
	case "S145":
		args = append(args, "-e", ".php")
	case "S146":
		args = append(args, "-e", ".php,.asp,.jsp")
	}
	if mc := s.Picks["status-match"]; mc != "" {
		switch mc {
		case "status-200":
			args = append(args, "-mc", "200")
		case "status-200-301-302":
			args = append(args, "-mc", "200,301,302")
		case "status-all":
			args = append(args, "-mc", "200,204,301,302,307,401,403,405,500")
		}
	}
	if s.Picks["recursion"] == "S143" {
		// batch09: recursion depth was unbounded.
		args = append(args, "-recursion", "-recursion-depth", "1")
	}
	if s.Picks["filter"] == "S148" {
		args = append(args, "-fs", "0")
	}
	if s.Picks["method"] == "S54" {
		args = append(args, "-X", "POST")
	}
	// batch09 CRITICAL: the strategy argv dropped -rate
	// entirely (vendor rate 0 = unlimited, -t 40) whenever a
	// strategy engine was set. Rate/thread/calibration pins
	// are appended AFTER strategy picks, unconditionally.
	args = append(args, "-s", "-rate", fmt.Sprint(rate), "-t", "2", "-ac", "-timeout", "5", "-noninteractive", "-maxtime", "300")
	return args, stdin
}

// resolveFFUFWordlist resolves a wordlist filename to a path,
// or "" when none is found. It tries $SHIKARI_WORDLISTS, the
// exe-dir wordlists dir, and the SecLists raft paths.
func resolveFFUFWordlist(value string) string {
	name := map[string]string{
		"S92": "common.txt",
		"S93": "raft-medium-words.txt",
		"S94": "raft-large-words.txt",
	}[value]
	if name == "" {
		return ""
	}
	cands := []string{}
	if dir := os.Getenv("SHIKARI_WORDLISTS"); dir != "" {
		cands = append(cands, filepath.Join(dir, name))
	}
	if exe, err := os.Executable(); err == nil {
		cands = append(cands, filepath.Join(filepath.Dir(exe), "wordlists", name))
	}
	cands = append(cands,
		filepath.Join("D:", "tools", "SecLists", "Discovery", "Web-Content", name),
		filepath.Join(os.Getenv("HOME"), "SecLists", "Discovery", "Web-Content", name),
	)
	for _, c := range cands {
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
			return c
		}
	}
	return ""
}

// recordStrategyOutcome records one selection's outcome in
// strategy_history (Phase B feedback, DESIGN.md §6). Best-effort:
// an open or record failure is swallowed (the audit in
// strategy.json is the record of truth, the store is the
// learning layer — a missing store must never fail a run).
// The optional shared store (Phase C C2, DESIGN.md §5.5) is the
// engine's store: when non-nil the outcome is recorded through
// it (no open/close — the engine owns the handle, closed once
// by Engine.Close()); when nil/absent the store is opened from
// the DAG's RunDir (or "." when unset) and closed here.
func (r *runnerEnv) recordStrategyOutcome(sel strategy.Selection, shared ...*store.Store) {
	// Brain v2 Phase C (C4, §7.1): the outcome event, at
	// record time. Callers set sel.Outcome before calling
	// (finishStep / ffufFallback), so the event carries the
	// recorded outcome; an empty outcome emits nothing. This
	// is the DAG's single outcome funnel — one emit covers
	// every H2 step runner and both fallbacks.
	if sel.Outcome != "" {
		events.Emit(events.StrategyOutcomeWithReason(sel.Strategy.Tool, sel.Strategy.Key(), sel.Outcome, sel.OutcomeReason))
	}
	if len(shared) > 0 && shared[0] != nil {
		_ = shared[0].RecordStrategy(store.StrategyRecord{
			Tool: sel.Strategy.Tool, TargetType: sel.Context.TargetType,
			Variants: sel.Strategy.Variants, Outcome: sel.Outcome, Note: sel.OutcomeReason,
		})
		return
	}
	dir := r.cfg.RunDir
	if dir == "" {
		dir = "."
	}
	st, err := store.Open(store.DefaultPath(dir))
	if err != nil {
		return
	}
	// The store opened here must be closed: every call leaked
	// a handle (and a Windows file lock on shikari.db) before
	// this — Brain v2 Phase B fixround: the ffuf pilot test
	// failed its TempDir cleanup on the laptop because this
	// handle (opened from RunDir = the temp dir) stayed open.
	defer st.Close()
	_ = st.RecordStrategy(store.StrategyRecord{
		Tool: sel.Strategy.Tool, TargetType: sel.Context.TargetType,
		Variants: sel.Strategy.Variants, Outcome: sel.Outcome, Note: sel.OutcomeReason,
	})
}

// gobusterFallback runs the REAL gobuster binary (dir mode, stdin
// wordlist via -w - is NOT supported by gobuster, so the wordlist
// is written to a temp file that is removed afterwards) over the
// same common-path list. Second fallback after ffuf.
func (r *runnerEnv) gobusterFallback(ctx context.Context, st *State) (*StepOutput, error) {
	f, err := os.CreateTemp("", "shikari-gobuster-*.txt")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(strings.Join(commonPaths, "\n") + "\n"); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	// Rate: --delay is per-thread; -t 2 --delay 400ms = 5 rps
	// global budget (batch01). -e prints full URLs for the parser.
	args, sel := r.strategyArgs(st, "gobuster", "dir", "-u", st.BaseURL,
		"-w", f.Name(), "-t", "2", "--delay", "400ms", "-s", "200,301,302,403", "-q", "--no-progress", "-e", "--status-codes-blacklist=")
	// The fallback's wordlist is the built-in common-path list by
	// design (a bounded probe, not a brute-force scan): a
	// strategy -w fragment must not replace the temp file with a
	// bigger SecLists file. The other fragments (mode=dir only —
	// bare mode words are dropped by the merge; extensions;
	// status) still apply.
	args = restoreFlagValue(args, "-w", f.Name())
	out, err := r.runTool(ctx, "gobuster", "", args...)
	if err != nil && !watchKillWithOutput(out, err) {
		return nil, err
	}
	var eps []string
	for _, line := range splitLines(out) {
		// gobuster -q -e prints "<full-url> (Status: 200) ..."
		// lines; without -e it prints "/path (Status: ...)".
		p := strings.TrimSpace(line)
		if i := strings.Index(p, " "); i > 0 {
			p = p[:i]
		}
		switch {
		case strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://"):
			eps = append(eps, p)
		case strings.HasPrefix(p, "/"):
			eps = append(eps, st.BaseURL+p)
		}
	}
	eps = dedupeAppend([]string{st.BaseURL + "/"}, eps...)
	return r.finishStep(&StepOutput{Count: len(eps), Endpoints: eps,
		Note: fmt.Sprintf("gobuster: %d endpoint(s) from common-path probe", len(eps))}, sel, 1), nil
}

// --- helpers ---

// restoreFlagValue sets a flag's value back to want (used when a
// strategy fragment must not override a runner-fixed value — the
// gobuster fallback's -w temp file). A missing flag is left alone.
func restoreFlagValue(args []string, flag, want string) []string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			args[i+1] = want
			return args
		}
	}
	return args
}

func splitLines(data []byte) []string {
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func liveHostsFromHttpx(recs []discovery.HttpxRecord) []string {
	var live []string
	for _, rec := range recs {
		if rec.Host != "" {
			live = append(live, rec.Host)
		}
	}
	return dedupeAppend(nil, live...)
}

func liveHostsFromURLs(urls []string, st *State) []string {
	var live []string
	for _, u := range urls {
		if p, err := url.Parse(u); err == nil && p.Hostname() != "" {
			live = append(live, p.Hostname())
		}
	}
	_ = st
	return dedupeAppend(nil, live...)
}

// filterScopeURLs is ingestURLs (one funnel): only scope-
// allowed hosts survive; LiveHosts membership alone is not
// scope (an OOS live host from a poisoned enum must not pass).
func (r *runnerEnv) filterScopeURLs(urls []string, st *State) []string {
	kept, _ := r.ingestURLs(urls)
	return kept
}

func sameHost(rawURL string, st *State) bool {
	p, err := url.Parse(rawURL)
	if err != nil || p.Hostname() == "" {
		return false
	}
	if p.Hostname() == st.Target || p.Hostname() == hostOf(st.BaseURL) {
		return true
	}
	for _, h := range st.LiveHosts {
		if p.Hostname() == h {
			return true
		}
	}
	return false
}

func hostOf(rawURL string) string {
	p, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return p.Hostname()
}

func resolveURL(base, ref string) string {
	b, err := url.Parse(base)
	if err != nil {
		return ""
	}
	u, err := b.Parse(ref)
	if err != nil {
		return ""
	}
	return u.String()
}

// hostAllowed mirrors the Scope Guard for the in-process
// fallbacks: only the target host (and live hosts) may be
// fetched. With no scope configured, only the target host.
func (r *runnerEnv) hostAllowed(host string) bool {
	if r.cfg.Scope != nil {
		return r.cfg.Scope.HostAllowed(host)
	}
	return host == r.cfg.Target || host == hostOf(r.base)
}

// rate is the scope subprocess budget (flow P0.2): DAG argv
// must honour scope rate 1, not hardcode 5. Capped at 5.
func (r *runnerEnv) rate() int { return discovery.SubprocessRate(r.cfg.Scope) }

// ingestHosts is the ONE scope funnel for DAG host surface
// (flow P0.1): every enum/live host passes hostAllowed
// (scope/wildcard, or target-only with no scope) before it can
// reach httpx/katana/hunters. Fail-closed, dropped counted.
func (r *runnerEnv) ingestHosts(names []string) (kept []string, dropped int) {
	seen := map[string]bool{}
	for _, n := range names {
		h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(n, ".")))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		if !r.hostAllowed(h) {
			dropped++
			continue
		}
		kept = append(kept, h)
	}
	return kept, dropped
}

// ingestURLs is the URL twin of ingestHosts: katana/gau/archive
// URLs on out-of-scope hosts are dropped, never probed. A live
// host list never widens scope by itself.
func (r *runnerEnv) ingestURLs(urls []string) (kept []string, dropped int) {
	seen := map[string]bool{}
	for _, u := range urls {
		u = strings.TrimSpace(u)
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		if !urlHostAllowed(u, r) {
			dropped++
			continue
		}
		kept = append(kept, u)
	}
	return kept, dropped
}

// urlForHost builds the probe URL for a host: same scheme as the
// base, host swapped in (keeps the twin's port).
func (r *runnerEnv) urlForHost(host string) string {
	b, err := url.Parse(r.base)
	if err != nil {
		return "https://" + host + "/"
	}
	if port := b.Port(); port != "" {
		b.Host = host + ":" + port
	} else {
		b.Host = host
	}
	b.Path = "/"
	b.RawQuery = ""
	return b.String()
}

// fetch GETs a URL through the Scope Guard client when configured
// (5 req/sec), else a plain 15s client. Only same-host URLs are
// fetched; anything else is an error, never a request.
func (r *runnerEnv) fetch(ctx context.Context, rawURL string) (string, error) {
	// Scope-aware check: with a wildcard scope, enumerated
	// subdomains are fetchable; without scope, target-only
	// (hostAllowed encodes both). Anything else is an error,
	// never a request.
	if !r.hostAllowed(hostOf(rawURL)) {
		return "", fmt.Errorf("fetch refused: %s is out of scope", hostOf(rawURL))
	}
	if r.cfg.Client != nil {
		res, err := r.cfg.Client.Get(rawURL)
		if err != nil {
			return "", err
		}
		if res.Status != 200 {
			return "", fmt.Errorf("GET %s: HTTP %d", rawURL, res.Status)
		}
		return res.Body, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	// Deepwave: the no-scope-client fallback still paces on
	// the global per-host gate (it was a bare client beside
	// the hunt's paced traffic).
	if err := (core.GlobalHostLimiter{}).WaitCtx(ctx, hostOf(rawURL), 5); err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 || !r.hostAllowed(req.URL.Hostname()) {
			return fmt.Errorf("fetch refused: redirect to %s is out of scope", req.URL.Hostname())
		}
		return nil
	}}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("GET %s: HTTP %d", rawURL, resp.StatusCode)
	}
	// 4 MiB cap, mirroring core.Client.GetFull for JS chunks.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// fetchRaw GETs a URL and returns the response (headers only are
// read by the caller; body is discarded).
func (r *runnerEnv) fetchRaw(ctx context.Context, rawURL string) (*http.Response, error) {
	if !r.hostAllowed(hostOf(rawURL)) {
		return nil, fmt.Errorf("fetch refused: %s is out of scope", hostOf(rawURL))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	// Deepwave: fetchRaw never used the scope client even
	// when configured (fetch does) -- pace it on the global
	// per-host gate at minimum.
	if err := (core.GlobalHostLimiter{}).WaitCtx(ctx, hostOf(rawURL), 5); err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 || !r.hostAllowed(req.URL.Hostname()) {
			return fmt.Errorf("fetch refused: redirect to %s is out of scope", req.URL.Hostname())
		}
		return nil
	}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	// Re-issue a HEAD-less minimal response carrier: callers only
	// read Header, which survives body close.
	return resp, nil
}

// sortedKeys is a small deterministic helper for logs.
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func urlHostAllowed(rawURL string, r *runnerEnv) bool {
	p, err := url.Parse(rawURL)
	if err != nil || p.Hostname() == "" {
		return false
	}
	return r.hostAllowed(p.Hostname())
}
