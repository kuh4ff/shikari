// Web-scanner runners, Batch 4 (tools lane, 2026-11-27): whatweb, tlsx,
// testssl, sslscan, nikto, wpscan. curl is PROVEN UNWIRED — see the
// package comment at the bottom.
//
// WSL-FIRST EXECUTION. Five of these six are Linux-only (apt method in
// the catalog: whatweb, testssl, sslscan, nikto, wpscan). On Windows
// they run inside WSL through the helpers already in tools/wsl.go —
// WSLAvailable, WSLToolPresent, WSLCommandContext, WSLWarning — NOT
// through ad-hoc wsl.exe calls in each runner. There was no need to
// invent a new tools/ helper: the only missing piece was a small
// per-runner resolution step (resolveLinuxTool), which lives here in
// package external because it is wiring logic, not a tools-package
// API. tlsx is the exception: it is a Go binary (method "go" in the
// catalog) that runs natively on Windows, so it resolves through
// tools.Resolve like every other native tool.
//
// The WSL contract, per the user's standing rule:
//   - Linux/macOS: resolve natively (tools.Resolve), run directly.
//   - Windows + WSL with a distro: run via wsl.exe -d <distro>.
//   - Windows + no WSL: SKIP with tools.WSLWarning() ("install WSL
//     or Linux") — the run warns, never fails.
//
// Path translation trap (why resolveLinuxTool returns a linuxTool
// with a path() method instead of a bare argv): WSLCommandContext
// only translates WHOLE arguments that look like drive-letter
// paths. A file path embedded in one argument —
// "--log-json=C:\...\whatweb.json", "--xml=<file>" — passes
// through untranslated and the tool inside WSL cannot write it.
// Every file path handed to a WSL-run tool therefore goes through
// lt.path(), which maps it to /mnt/<drive>/... first.
//
// Safety rules that apply to every runner here:
//  1. Scope-filter every base/host before a binary sees it
//     (HostAllowed on the hostname; bases come from
//     s.CrawlBases(), hosts from the inventory + bases).
//  2. Payload-gate nikto/wpscan (they send probe requests); the
//     discovery-phase four are read-only fingerprinting but still
//     only run in `discover --deep`, after the inventory is
//     assembled.
//  3. A missing binary, a missing WSL, a missing input or a failed
//     run is a skip with a reason, never a hunt failure and never
//     faked output.
//  4. No secret or API key value is ever read, printed, stored or
//     returned. The wpscan token check resolves through the §3.1
//     chain (stored keys.yaml value, then WPSCAN_API_TOKEN, then
//     either scan.yml — keys.ToolConfigResolver, credentials.go)
//     and only the boolean leaves it; the token itself reaches
//     the wpscan child process as a WPSCAN_API_TOKEN env var
//     (runResolvedToolEnv), never on argv — --api-token would
//     leak it into process lists and the ToolStart event.
//  5. Every run uses a context timeout (read the timeout BEFORE
//     cancel() — the same trap as RunDalfox) and events.Emit
//     ToolStart/ToolDone.
//
// DRIFT NOTES (pipelines.json vs reality, verified 2026-11-27):
//   - whatweb: pipelines.json documents argv ["{base_url}"] only and
//     notes "--log-json writes machine output" without using it.
//     The runner passes --log-json=<file> (manpages.debian.org /
//     kali.org: --log-json=FILE, Log JSON format) plus --quiet and
//     --no-errors. Default aggression only (no -a flag: the default
//     is -a 1, stealthy); -a 3/4 are never passed.
//   - tlsx: pipelines.json argv is CORRECT (-l, -silent, -json,
//     -tv, -cipher, -san; single-host -u ... -ve) and was already
//     flags_verified against bin/tlsx. The runner adds -duc
//     (disable update check — same rationale as uncover -duc /
//     trufflehog --no-update: no per-run phone-home to api.pdtm.sh)
//     and uses the bulk -l form only; the -ve single-host form is
//     the pipelines validate-phase variant, not wired here.
//   - testssl: pipelines.json argv [--jsonfile <file> <base>] is
//     CORRECT (man.archlinux.org: --jsonfile logs flat JSON, one
//     finding object per entry with id/severity/finding/cve/cwe;
//     --jsonfile-pretty is the STRUCTURED variant and is NOT
//     used). The runner adds --quiet (banner suppression, per the
//     pipelines note) and resolves the binary as "testssl" then
//     "testssl.sh": the Kali package installs /usr/bin/testssl.sh
//     and the bare `testssl` name is not guaranteed on every
//     install (kali.org shows `testssl --help` working, other
//     installs only have testssl.sh).
//   - sslscan: pipelines.json argv [--xml=<file> <base>] is
//     CORRECT (manpages: --xml=<file>, output results to an XML
//     file). The runner adds --no-colour (no ANSI in logs). The
//     target is a bare host[:port], NOT a URL — sslscan takes
//     [host:port | host].
//   - nikto: pipelines.json argv [-h <base>] is correct as far as
//     it goes; the runner adds -Format json -o <file> (the
//     pipelines note names them). JSON entries carry id (2.6+)
//     or osvdb (older) + method + url + msg + references — the
//     parser accepts both id keys. Default scan only: no -Tuning
//     (tuning is what would turn the scan into an exploit
//     attempt), no -mutate, no -evasion.
//   - wpscan: pipelines.json argv [--url <base>] is correct as
//     far as it goes; the runner adds --format json --output
//     <file> (kali.org), --enumerate vp,vt and --no-update.
//     --enumerate vp,vt is NARROWER than WPScan's default (which
//     also enumerates users 1-10 and media 1-100): user
//     enumeration harvests usernames and is not a vulnerability
//     scan, so it is out of scope here. --no-update avoids a DB
//     update network call per run (the user runs `wpscan
//     --update` themselves). WPScan exits 5 when it finds
//     vulnerabilities — that is a result, not a failure, so exit
//     5 is tolerated. WITHOUT an API token WPScan still runs and
//     enumerates versions/plugins/themes, but returns NO
//     vulnerability data (the API is the only source of CVE
//     lines); the runner records that in the summary instead of
//     treating an empty vulnerabilities section as an all-clear.
//
// sslscan vs testssl — DECISION (both wired, distinct roles):
// sslscan is the FAST pass (seconds per host: protocols, ciphers,
// cert, heartbleed — one handshake sweep per item) and testssl is
// the DEEP pass (minutes per host: ~100 named checks — protocol
// matrix, cipher matrix per version, forward secrecy, server
// defaults, every named TLS-stack vulnerability, HTTP headers).
// testssl's output is a strict superset of sslscan's on CONTENT,
// but not on COST: a full testssl run is 10-50x slower. So
// sslscan runs on up to 2 hosts every --deep (120s each) and
// testssl runs once per discover on the target root only (900s).
// Both write summaries only — TLS findings are HINTS, never
// auto-filed as candidates (a weak cipher is not a payable
// finding on its own).
//
// curl — PROVEN UNWIRED (not forced, documented, not decorated):
// curl's pipelines entry says "the universal validator — every
// PoC re-confirmation ultimately runs through curl-like
// requests", but no code path in this repo needs a curl binary:
//
//	(a) The Go client IS the raw fetcher. core.Client.GetFull
//	    (core/http.go) returns status, the FULL response headers
//	    (Result.Headers) and the body up to 4 MiB — status +
//	    headers + body, exactly what the pipelines parse block
//	    asks for. Its callers are the only raw-fetch consumers
//	    in the tree: discovery/endpoints.go (JS chunks, deep
//	    pages), modules/external/trufflehog.go (JS fetch) and
//	    the bugclass re-fetchers (api-key-leaks,
//	    client-side-path-traversal, dom-clobbering,
//	    hidden-parameters, prototype-pollution, spec). Every
//	    one of them already runs through the scope guard +
//	    rate limiter + the X-Bug-Bounty header.
//	(b) The validate phase replays through the Go client (pack
//	    replay) and through binaries (nuclei, trufflehog) —
//	    grep finds no validate code that shells out for a raw
//	    fetch, and no Go file in the tree invokes curl at all
//	    (only comments and the payload-blocklist regex mention
//	    it; cmd_tools.go even notes curl.exe "is not the
//	    catalog tool").
//	(c) The gaps a curl binary would close over the Go client
//	    do not exist for any caller: unredacted bytes (the
//	    client's Redact only masks secret-looking patterns —
//	    emails, bearer tokens, API keys, cookies, phones — by
//	    design, and no caller needs an unredacted secret);
//	    TLS handshake detail (now covered by tlsx, this
//	    batch); Host-header override (GetWithHost); no-redirect
//	    inspection (GetNoRedirect). Request smuggling / raw
//	    socket control is destructive and out of scope.
//
// Wiring curl would create a parallel, unguarded HTTP client
// (no scope guard, no rate limiter, no redaction, no
// X-Bug-Bounty header) for zero new capability. It stays
// catalog-only. It activates the day a caller needs a fetch the
// Go client cannot produce — no such caller exists today.
package external

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/events"
	"shikari/core/strategy"
	"shikari/discovery"
	"shikari/tools"
)

// Timeouts per run, with justification.
//   - whatweb 120s/base: one request per target at default
//     aggression, plus plugin matching; 120s absorbs a slow
//     origin and a redirect chain.
//   - tlsx 120s for the whole bulk run: one TLS handshake per
//     host, all in parallel; 10 hosts finish in seconds.
//   - testssl 900s for the single deep host: the full check
//     matrix is minutes per host by design (cipher enumeration
//     alone is hundreds of handshakes); 900s is the cap that
//     keeps one discover from stalling past a quarter hour.
//   - sslscan 120s/host: one sweep per host, seconds in
//     practice; 120s absorbs a slow handshake set.
//   - nikto 300s/base: thousands of signature probes per base;
//     300s bounds one base, and the cap (2 bases) bounds the run.
//   - wpscan 300s for the single base: passive detection plus
//     vp/vt enumeration; 300s absorbs the WPScan API round trips
//     (25 free calls/day — a large plugin set can be slow).
const (
	whatwebTimeout = 120 * time.Second
	tlsxTimeout    = 120 * time.Second
	testsslTimeout = 900 * time.Second
	sslscanTimeout = 120 * time.Second
	niktoTimeout   = 300 * time.Second
	// NEXT12: old-nikto XML fallback runs the full intended
	// category set (exclusion tuning, ~2989 checks lab) at
	// -Pause 0.2 = ~600s/base; 900s bounds it (flow timeoutS
	// 1200). Modern json path keeps 300s.
	niktoOldTimeout = 900 * time.Second
	wpscanTimeout   = 300 * time.Second
)

// Caps. Stored lists are capped so a huge result cannot bloat a
// summary file; Counts always reflect the full (pre-cap) total.
const (
	maxWhatWebBases = 8   // bases fingerprinted per discover --deep (NEXT137: cap 4 ne IIS base kaat diya tha, tech:iis mint hi nahi hua; inventory roots alag service hain, truncation named rehta hai)
	maxTLSXHosts    = 100 // batch08: hosts per tlsx bulk run (cap 10 truncated live surface; -c 5 pinned)
	maxTestSSLHosts = 1   // testssl runs once, on the target root only
	maxSSLScanHosts = 2   // hosts in the sslscan fast pass
	maxNiktoBases   = 2   // bases scanned per hunt
	maxNiktoStored  = 50  // nikto candidates stored (deduped)
	maxWPScanBases  = 1   // wpscan runs once, on the first WP base only
	maxWPScanStored = 50  // wpscan candidates stored (deduped)
)

// testsslBinaries are the binary names tried in order for the
// deep TLS audit. The Kali package installs /usr/bin/testssl.sh;
// the bare `testssl` name exists on some installs (kali.org
// shows `testssl --help`) and not others. Trying both and
// recording which one ran keeps the runner honest on either.
var testsslBinaries = []string{"testssl", "testssl.sh"}

// ------------------------------------------------------- WSL execution

// linuxTool is a resolved linux-only binary: how to invoke it on
// this machine. argv is the launcher prefix — [resolved native
// path] on Linux/macOS, [wsl.exe -d <distro> <binary>] on
// Windows. name is the binary name as invoked inside the
// launcher (the resolved candidate, e.g. "testssl.sh").
type linuxTool struct {
	argv   []string
	name   string
	distro string
	viaWSL bool
}

// path converts a Windows file path for the tool's filesystem:
// under WSL it becomes /mnt/<drive>/..., natively it is
// unchanged. Callers MUST use it for any file path passed as
// (part of) an argument — WSLCommandContext only translates
// whole arguments that look like drive-letter paths, so
// "--log-json=C:\..." would pass through untranslated and the
// tool inside WSL could not write it.
func (t linuxTool) path(p string) string {
	if t.viaWSL {
		return tools.WinPathToWSL(p)
	}
	return p
}

// resolveLinuxTool resolves one of candidates for this OS: native
// tools.Resolve on Linux/macOS; on Windows the WSL path
// (WSLAvailable + WSLToolPresent). skip is non-empty when the tool
// cannot run here. On Windows without WSL it carries
// tools.WSLWarning() — the run warns, never fails. On Windows a
// native Windows binary of the same name is deliberately NOT
// accepted: these are Linux-only catalog tools (apt method) and
// the supported Windows path is WSL.
func resolveLinuxTool(candidates ...string) (linuxTool, string) {
	nativeResolve := func(b string) (string, bool) {
		p, _, ok := tools.Resolve(b)
		return p, ok
	}
	var lt linuxTool
	var note string
	if runtime.GOOS == "windows" {
		distro, ok := tools.WSLAvailable()
		lt, note = resolveLinuxToolFor("windows", distro, ok, tools.WSLToolPresentE, nativeResolve, candidates...)
	} else {
		lt, note = resolveLinuxToolFor(runtime.GOOS, "", false, nil, nativeResolve, candidates...)
	}
	// Integration: linux-only / missing-in-WSL is a journal
	// record (not-applicable / blocked with the exact reason),
	// never silent absence. Deduped in core.
	if note != "" && len(candidates) > 0 {
		core.RecordToolSkipClassified(candidates[0], note)
	}
	return lt, note
}

// resolveLinuxToolFor is resolveLinuxTool with the OS facts
// injected, so tests can exercise the Windows branches on the
// VM without spawning wsl.exe. goos is runtime.GOOS in
// production; distro + wslOK are tools.WSLAvailable()'s answer;
// wslPresent is tools.WSLToolPresentE (nil when goos is not
// windows); nativeResolve wraps tools.Resolve.
//
// The skip reason must be TRUE (lane C, 23 Dec 2026): a probe
// that could not verify presence (guest wedged/booting, wsl.exe
// failure) is named "could not be verified ... NOT proven
// missing", never "not installed" - the user hunt reported
// msfconsole/openssl/whatweb/nikto missing from kali-linux
// while all were installed, because the old bool probe merged
// probe-failure into missing. Only a guest-proven absence earns
// the install hint, and the hint names the catalog PACKAGE
// (msfconsole -> metasploit-framework; `apt install msfconsole`
// installs nothing).
func resolveLinuxToolFor(goos, distro string, wslOK bool, wslPresent func(string, string) (string, bool, error), nativeResolve func(string) (string, bool), candidates ...string) (linuxTool, string) {
	if len(candidates) == 0 {
		return linuxTool{}, "no binary name given"
	}
	if goos == "windows" {
		if !wslOK {
			// Standing rule: the tool itself warns to install
			// WSL or Linux. Never a failure, never silent.
			return linuxTool{}, strings.Join(candidates, "/") + " is a linux-only tool (not installed) - " + tools.WSLWarning()
		}
		var probeErr error
		for _, b := range candidates {
			if wslPresent == nil {
				break
			}
			guestPath, present, err := wslPresent(distro, b)
			if err != nil {
				probeErr = err
				continue
			}
			if present {
				// Execute the resolved guest path, not the
				// bare name: a guest PATH without /usr/bin
				// must not break a binary the probe found.
				exe := guestPath
				if exe == "" {
					exe = b
				}
				return linuxTool{
					argv:   []string{"wsl.exe", "-d", distro, exe},
					name:   b,
					distro: distro,
					viaWSL: true,
				}, ""
			}
		}
		if probeErr != nil {
			return linuxTool{}, fmt.Sprintf("%s presence in WSL distro %q could not be verified (%v) - NOT proven missing, no install hint applies; retry when the WSL guest answers",
				strings.Join(candidates, " or "), distro, probeErr)
		}
		return linuxTool{}, fmt.Sprintf("%s not installed in WSL distro %q (guest-proven absent; install it there: %s)",
			strings.Join(candidates, " or "), distro, wslInstallHint(distro, candidates[0]))
	}
	for _, b := range candidates {
		if p, ok := nativeResolve(b); ok {
			return linuxTool{argv: []string{p}, name: b}, ""
		}
	}
	return linuxTool{}, fmt.Sprintf("%s not installed - run `shikari tools install %s`",
		strings.Join(candidates, " or "), candidates[0])
}

// wslInstallHint is the one-line install hint for a linux-only
// tool in the WSL distro. The apt package comes from the
// catalog (binary msfconsole is package metasploit-framework,
// binary testssl.sh is package testssl.sh); the bare binary
// name is only the fallback when the catalog has no package.
func wslInstallHint(distro, binary string) string {
	pkg := binary
	if t := tools.LookupTool(binary); t != nil && t.Package != "" {
		pkg = t.Package
	}
	return fmt.Sprintf("wsl -d %s sudo apt install -y %s", distro, pkg)
}

// runResolvedTool runs an already-resolved linux tool with a
// context timeout and returns stdout. toleratedExit is an exit
// code that counts as success (wpscan exits 5 when it finds
// vulnerabilities — a result, not a failure); -1 means no
// tolerated exit. Mirrors runRecon's timeout-before-cancel and
// ToolStart/ToolDone contract, but builds the command through
// tools.WSLCommandContext on Windows so Windows paths in args
// are translated to /mnt/<drive>/ paths. No child env is
// injected here; use runResolvedToolEnv for that.
func runResolvedTool(lt linuxTool, timeout time.Duration, toleratedExit int, args ...string) (out []byte, exit int, timedOut bool, err error) {
	return runResolvedToolEnv(lt, timeout, toleratedExit, nil, args...)
}

// runResolvedToolStrat is runResolvedTool with a Brain v2 strategy
// (Phase C H1): the strategy's argv fragments are merged into the
// caller's args before exec (strategy.ApplyFragments — the
// runner's explicit argv wins on collision; nil strat = fixed
// baseline, byte-identical). The tool's own argv (lt.argv — the
// resolved binary path) is never a fragment target.
func runResolvedToolStrat(lt linuxTool, timeout time.Duration, toleratedExit int, strat *strategy.Strategy, args ...string) (out []byte, exit int, timedOut bool, err error) {
	return runResolvedToolEnvStrat(lt, timeout, toleratedExit, nil, strat, args...)
}

// runResolvedToolEnv is runResolvedTool with child-process env
// assignments ("VAR=value") added on top of the inherited
// environment (see credentials.go — tokens reach tools via the
// child env only, never argv, never logs). On the WSL path the
// assignments travel as `wsl -d <distro> env VAR=value ...
// <binary>` (tools.WSLCommandContextEnv) — plain env
// inheritance does not cross into the WSL guest, so a stored
// token would otherwise never reach a WSL-run tool.
func runResolvedToolEnv(lt linuxTool, timeout time.Duration, toleratedExit int, env []string, args ...string) (out []byte, exit int, timedOut bool, err error) {
	return runResolvedToolEnvStrat(lt, timeout, toleratedExit, env, nil, args...)
}

// runResolvedToolEnvStrat is runResolvedToolEnv with a Brain v2
// strategy (Phase C H1).
func runResolvedToolEnvStrat(lt linuxTool, timeout time.Duration, toleratedExit int, env []string, strat *strategy.Strategy, args ...string) (out []byte, exit int, timedOut bool, err error) {
	args = strategy.ApplyFragmentsFor(lt.name, args, strat)
	argv := append(append([]string{}, lt.argv...), args...)
	// batch09: nosqli -d carries POST default data (may hold
	// credentials); the event argv redacts it (sqlmap --headers
	// precedent). The real argv is unchanged.
	eventArgv := argv
	if lt.name == "nosqli" {
		eventArgv = append([]string{}, argv...)
		for i := 0; i+1 < len(eventArgv); i++ {
			if eventArgv[i] == "-d" || eventArgv[i] == "--data" {
				eventArgv[i+1] = "<redacted>"
			}
		}
	}
	// Root-cause lane B: aggregate lease + journal (WSL/native
	// webscan tools were outside both). Journal uses eventArgv
	// so redacted args (nosqli -d) never reach disk.
	lease, leaseHosts, fairArgv, leaseErr := core.AcquireArgvLeaseFair(argv, "", 2*time.Minute)
	if leaseErr != nil {
		core.JournalToolRun(lt.name, eventArgv, -1, 0, nil, nil, "skipped: "+leaseErr.Error())
		return nil, -1, false, leaseErr
	}
	argv = fairArgv
	if len(fairArgv) >= len(lt.argv) {
		args = fairArgv[len(lt.argv):]
	}
	if lt.name != "nosqli" {
		eventArgv = argv
	}
	if lease != nil {
		defer lease.Release()
	}
	// Lane C toolwatch: soft=timeout, extension on measured
	// progress (output/file/CPU), stall kill by name. WSL
	// runs: CPU is wsl.exe's, output files under /mnt may be
	// invisible — output+CPU still govern (named limit).
	ctx, cancel := context.WithCancel(core.HuntContext())
	events.Emit(events.ToolStart(eventArgv))
	start := time.Now()
	var cmd *exec.Cmd
	if lt.viaWSL {
		if len(env) > 0 {
			cmd = boundToolCmd(tools.WSLCommandContextEnv(ctx, lt.distro, lt.name, env, args...))
		} else {
			cmd = boundToolCmd(tools.WSLCommandContext(ctx, lt.distro, lt.name, args...))
		}
	} else {
		cmd = boundToolCmd(exec.CommandContext(ctx, argv[0], argv[1:]...))
		if len(env) > 0 {
			cmd.Env = append(os.Environ(), env...)
		}
	}
	watched := runWatchedCmd(ctx, cancel, cmd, lt.name, argv, timeout, 0, nil)
	out, runErr := watched.Out, watched.Err
	// Read the timeout BEFORE cancelling (dalfox trap).
	timedOut = watched.TimedOut() || ctx.Err() != nil
	cancel()
	ms := time.Since(start).Milliseconds()
	exit = -1
	if cmd.ProcessState != nil {
		exit = cmd.ProcessState.ExitCode()
	}
	journal := func(errStr string) {
		core.JournalToolRun(lt.name, eventArgv, exit, ms, out, watched.Stderr, errStr)
		if lease != nil {
			core.ReportSubprocessOutcome(leaseHosts, string(out))
			core.AddToolRequestsEstimate(int64(lease.Rate) * ms / 1000)
		}
	}
	if timedOut {
		note := argv[0] + " timed out after " + timeout.String()
		if watched.Verdict.Killed() {
			note = watchNote(lt.name, timeout, watched.Verdict)
		}
		events.Emit(events.ToolDone(eventArgv, -1, ms, note))
		exit = -1
		journal(note)
		return out, -1, true, nil
	}
	if runErr != nil && exit != toleratedExit {
		note := fmt.Sprintf("%s failed (exit %d): %s", lt.name, exit, tailString(string(out), 200))
		events.Emit(events.ToolDone(eventArgv, exit, ms, note))
		journal(note)
		return out, exit, false, runErr
	}
	note := fmt.Sprintf("%s: %d byte(s) output", lt.name, len(out))
	if len(out) == 0 {
		note += " (DEGRADED-EMPTY: not proof of a clean scan)"
	}
	if exit == toleratedExit {
		note = fmt.Sprintf("%s: findings present (exit %d)", lt.name, exit)
	}
	events.Emit(events.ToolDone(eventArgv, exit, ms, note))
	journal("")
	return out, exit, false, nil
}

// writeLinesTemp writes lines to a temp file and returns its
// path; the caller removes it. Used for tlsx -l host files.
func writeLinesTemp(pattern string, lines []string) (string, error) {
	f, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", err
	}
	name := f.Name()
	if _, err := f.WriteString(strings.Join(lines, "\n") + "\n"); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

// tlsHosts returns the distinct in-scope HTTPS hosts to probe
// with a TLS tool: base hosts first (the target root is what
// testssl audits), then distinct hosts from the inventory's
// https endpoints. host is "host" or "host:port" (no scheme —
// sslscan takes a bare host, tlsx takes host[:port] in its
// -l file). HTTP-only hosts are dropped: a TLS tool has
// nothing to audit there. Capped at capN, first-seen order.
func tlsHosts(inv discovery.Inventory, s *core.Scope, bases []string, capN int) []string {
	seen := map[string]bool{}
	var out []string
	add := func(rawurl string) {
		if len(out) >= capN {
			return
		}
		u, err := url.Parse(rawurl)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return
		}
		if !s.HostAllowed(u.Hostname()) {
			return
		}
		if seen[u.Host] {
			return
		}
		seen[u.Host] = true
		out = append(out, u.Host)
	}
	for _, b := range bases {
		add(b)
	}
	for _, ep := range inv.Endpoints {
		add(ep.URL)
	}
	return out
}

// httpsBases returns the in-scope https bases (full URLs) from
// bases, capped. whatweb/nikto/wpscan take full URLs; the TLS
// tools take hosts (see tlsHosts).
func httpsBases(s *core.Scope, bases []string, capN int) []string {
	var out []string
	for _, b := range bases {
		if len(out) >= capN {
			break
		}
		u, err := url.Parse(b)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			continue
		}
		if !s.HostAllowed(u.Hostname()) {
			continue
		}
		out = append(out, b)
	}
	return out
}

// -------------------------------------------------------------- whatweb

// WhatWebResult is one base's fingerprint: the plugin names
// whatweb matched, with versions where it found them.
type WhatWebResult struct {
	Base      string   `json:"base"`
	Status    int      `json:"http_status,omitempty"`
	Tech      []string `json:"tech"`
	WordPress bool     `json:"wordpress"`
}

// WhatWebSummary is whatweb.json: the tech stack per base. It
// feeds the wpscan WordPress gate (WordPress flag per base) and
// nuclei/webanalyze corroboration. Fingerprint only — no
// candidate is ever created from a whatweb match alone.
type WhatWebSummary struct {
	Tool         string          `json:"tool"`
	Found        bool            `json:"found"`
	Ran          bool            `json:"ran"`
	Note         string          `json:"note,omitempty"`
	Results      []WhatWebResult `json:"results"`
	BasesScanned int             `json:"bases_scanned"`
	Capped       bool            `json:"capped"`
}

// parseWhatWeb parses `whatweb --log-json=<file>` output: a JSON
// ARRAY of target objects, each {"target", "http_status",
// "plugins": {"Name": {"string": [...], "version": [...]}}}.
// A single target object and JSONL (one object per line) are
// accepted as fallbacks so a version that logs differently still
// yields a fingerprint. The "Email" plugin is DROPPED on
// purpose: it carries addresses scraped from the page, and a
// fingerprint summary must never store third-party personal
// data. Plugin names are sorted for a deterministic summary.
func parseWhatWeb(data []byte) []WhatWebResult {
	type plugin struct {
		String  []string `json:"string"`
		Version []string `json:"version"`
	}
	type target struct {
		Target     string            `json:"target"`
		HTTPStatus int               `json:"http_status"`
		Plugins    map[string]plugin `json:"plugins"`
	}
	decode := func(b []byte) []target {
		var arr []target
		if err := json.Unmarshal(b, &arr); err == nil {
			return arr
		}
		var one target
		if err := json.Unmarshal(b, &one); err == nil && one.Target != "" {
			return []target{one}
		}
		return nil
	}
	targets := decode(data)
	if targets == nil {
		// JSONL fallback: one object per line.
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			targets = append(targets, decode([]byte(line))...)
		}
	}
	var out []WhatWebResult
	for _, tg := range targets {
		if tg.Target == "" {
			continue
		}
		r := WhatWebResult{Base: tg.Target, Status: tg.HTTPStatus}
		names := make([]string, 0, len(tg.Plugins))
		for name := range tg.Plugins {
			if strings.EqualFold(name, "Email") {
				continue
			}
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if strings.EqualFold(name, "WordPress") {
				r.WordPress = true
			}
			p := tg.Plugins[name]
			tech := name
			if len(p.Version) > 0 {
				tech += "[" + strings.Join(p.Version, ", ") + "]"
			} else if len(p.String) > 0 {
				tech += "[" + strings.Join(p.String, ", ") + "]"
			}
			r.Tech = append(r.Tech, tech)
		}
		out = append(out, r)
	}
	return out
}

// runWhatWebBase runs `whatweb --log-json=<file> --quiet
// --no-errors <base>` once and returns the parsed result. The
// log file is the parse source; stdout is ignored (it is the
// human brief log, suppressed by --quiet anyway).
func runWhatWebBase(lt linuxTool, base string, strat *strategy.Strategy) (WhatWebResult, error) {
	tmp, err := os.MkdirTemp("", "shikari-whatweb-*")
	if err != nil {
		return WhatWebResult{}, fmt.Errorf("whatweb: cannot make temp dir: %w", err)
	}
	defer os.RemoveAll(tmp)
	outFile := filepath.Join(tmp, "whatweb.json")
	// -a 1/-t 1 pinned (batch03): vendor defaults are aggression 1
	// but 25 threads. Hunt-next4: whatweb 0.5.5 "-a=1" reject
	// karta hai ("=1 is invalid", phir bhi exit 0); "-a 1" sahi hai.
	argv := []string{"-a", "1", "-t", "1", "--log-json=" + lt.path(outFile), "--quiet", "--no-errors", base}
	_, _, timedOut, runErr := runResolvedToolStrat(lt, whatwebTimeout, -1, strat, argv...)
	if timedOut {
		return WhatWebResult{}, fmt.Errorf("whatweb timed out after %s on %s", whatwebTimeout, base)
	}
	if runErr != nil {
		return WhatWebResult{}, fmt.Errorf("whatweb failed on %s: %v", base, runErr)
	}
	data, err := os.ReadFile(outFile)
	if err != nil || len(data) == 0 {
		return WhatWebResult{}, fmt.Errorf("whatweb: no --log-json output for %s (is the json gem installed? whatweb needs it for JSON logging)", base)
	}
	results := parseWhatWeb(data)
	if len(results) == 0 {
		return WhatWebResult{}, fmt.Errorf("whatweb: unparseable --log-json output for %s", base)
	}
	return results[0], nil
}

// WhatWebBases is the fingerprint base list: crawl bases first,
// then in-scope inventory roots (http before https -- https
// roots are already TLS-probed, and the cap must not starve a
// CMS root on another port). NEXT126: crawl-base-only meant a
// WordPress/Joomla service on its own port was never
// fingerprinted, so tech:wordpress/tech:joomla could not mint
// from whatweb even with the surface live.
func WhatWebBases(inv discovery.Inventory, s *core.Scope, crawlBases []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(b string) {
		if b == "" || seen[b] {
			return
		}
		if u, err := url.Parse(b); err != nil || u.Host == "" ||
			(s != nil && !s.HostAllowed(u.Hostname())) {
			return
		}
		seen[b] = true
		out = append(out, b)
	}
	for _, b := range crawlBases {
		add(b)
	}
	roots := inventoryRoots(inv)
	sort.SliceStable(roots, func(i, j int) bool {
		hi := strings.HasPrefix(roots[i], "https://")
		hj := strings.HasPrefix(roots[j], "https://")
		if hi != hj {
			return hj // http roots before https roots
		}
		return roots[i] < roots[j]
	})
	for _, r := range roots {
		add(r)
	}
	return out
}

// RunWhatWeb fingerprints each crawl base with whatweb (default
// aggression only — no -a flag, so the run stays at -a 1
// stealthy) and writes whatweb.json under outDir (the discovery
// dir). One run per base, capped at maxWhatWebBases. Returns a
// discovery.ToolStatus so cmdDiscover folds it into the tools
// list like every other discovery step. Check order is input
// first, binary second (the Batch 3 most-specific-reason rule):
// a no-bases run reports "no bases", not "not installed".
func RunWhatWeb(s *core.Scope, bases []string, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	// Scope-filter every base before a binary sees it (batch03:
	// the package safety rule claimed this, the code did not).
	if s != nil {
		filtered := bases[:0:0]
		for _, b := range bases {
			if u, err := url.Parse(b); err == nil && s.HostAllowed(u.Hostname()) {
				filtered = append(filtered, b)
			}
		}
		bases = filtered
	}
	cappedBases := bases
	capped := false
	if len(cappedBases) > maxWhatWebBases {
		cappedBases = cappedBases[:maxWhatWebBases]
		capped = true
	}
	if len(cappedBases) == 0 {
		return discovery.ToolStatus{Tool: "whatweb", Found: false, Ran: false, Note: "whatweb: no bases to fingerprint"}
	}
	lt, skip := resolveLinuxTool("whatweb")
	if skip != "" {
		return discovery.ToolStatus{Tool: "whatweb", Found: false, Ran: false, Note: "whatweb: " + skip}
	}
	sum := WhatWebSummary{Tool: "whatweb", Found: true, Capped: capped}
	var failures []string
	for _, b := range cappedBases {
		r, err := runWhatWebBase(lt, b, strat)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		sum.Results = append(sum.Results, r)
	}
	if len(sum.Results) == 0 {
		return discovery.ToolStatus{Tool: "whatweb", Found: true, Ran: false,
			Note: "whatweb: every base failed: " + strings.Join(failures, "; ")}
	}
	sum.Ran = true
	sum.BasesScanned = len(sum.Results)
	wp := 0
	for _, r := range sum.Results {
		if r.WordPress {
			wp++
		}
	}
	sum.Note = fmt.Sprintf("whatweb: %d base(s) fingerprinted (%d WordPress)", len(sum.Results), wp)
	if capped {
		sum.Note += fmt.Sprintf(" (bases capped at %d)", maxWhatWebBases)
	}
	if len(failures) > 0 {
		sum.Note += "; failed bases: " + strings.Join(failures, "; ")
	}
	if err := writeReconSummary(outDir, "whatweb.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "whatweb", Found: true, Ran: true,
			Note: "whatweb: cannot write whatweb.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "whatweb", Found: true, Ran: true, Note: sum.Note}
}

// ----------------------------------------------------------------- tlsx

// TLSXResult is one host's TLS probe: the negotiated version and
// cipher plus the certificate's SANs and trust flags.
type TLSXResult struct {
	Host       string   `json:"host"`
	IP         string   `json:"ip,omitempty"`
	Port       int      `json:"port,omitempty"`
	TLSVersion string   `json:"tls_version,omitempty"`
	Cipher     string   `json:"cipher,omitempty"`
	SANs       []string `json:"sans,omitempty"`
	Expired    bool     `json:"expired,omitempty"`
	SelfSigned bool     `json:"self_signed,omitempty"`
	Mismatched bool     `json:"mismatched,omitempty"`
}

// TLSXSummary is tlsx.json: the TLS probe per host. Feeds the
// fingerprint (TLS version/cipher) and known-CVE correlation as
// HINTS only — a weak version/cipher is never a candidate.
type TLSXSummary struct {
	Tool  string       `json:"tool"`
	Found bool         `json:"found"`
	Ran   bool         `json:"ran"`
	Note  string       `json:"note,omitempty"`
	Hosts []TLSXResult `json:"hosts"`
}

// parseTLSX parses `tlsx -json` output: one JSON object per line
// ({"host", "ip", "port", "tls_version", "cipher",
// "subject_an"/"san", "expired", "self_signed",
// "mismatched", ...}). A line that is not JSON, or has no host,
// is dropped — a probe failure is not a host. SANs are read
// from "san" first, then "subject_an" (the clients-package
// field name), then "subject_alt_names".
func parseTLSX(out []byte) []TLSXResult {
	var hosts []TLSXResult
	seen := map[string]bool{}
	seenHost := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			continue
		}
		host, _ := m["host"].(string)
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		r := TLSXResult{Host: host}
		if v, ok := m["ip"].(string); ok {
			r.IP = v
		}
		// NEXT125: real tlsx emits "port":"8443" (string);
		// float64-only read dropped it, and host-only dedup
		// folded same-host different-port probes into one.
		switch v := m["port"].(type) {
		case float64:
			r.Port = int(v)
		case string:
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				r.Port = n
			}
		}
		key := host
		if r.Port > 0 {
			key = host + ":" + strconv.Itoa(r.Port)
		} else if seenHost[host] {
			// Port-less repeat of an already-probed host adds
			// no endpoint identity -- fold it. Same host on
			// two explicit ports stays two rows (8443/9443).
			continue
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		seenHost[host] = true
		if v, ok := m["tls_version"].(string); ok {
			r.TLSVersion = v
		}
		if v, ok := m["cipher"].(string); ok {
			r.Cipher = v
		}
		for _, k := range []string{"san", "subject_an", "subject_alt_names"} {
			if v, ok := m[k].([]any); ok {
				for _, item := range v {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						r.SANs = append(r.SANs, strings.TrimSpace(s))
					}
				}
				break
			}
		}
		if v, ok := m["expired"].(bool); ok {
			r.Expired = v
		}
		if v, ok := m["self_signed"].(bool); ok {
			r.SelfSigned = v
		}
		if v, ok := m["mismatched"].(bool); ok {
			r.Mismatched = v
		}
		hosts = append(hosts, r)
	}
	return hosts
}

// RunTLSX probes the in-scope HTTPS hosts with tlsx (one bulk
// run over a hosts file: `tlsx -l <file> -silent -json -tv
// -cipher -san -duc`) and writes tlsx.json under outDir. tlsx
// is a Go binary, so it resolves natively through
// tools.Resolve — no WSL. The -ve single-host variant in
// pipelines.json is the validate-phase form and is not wired
// here; discovery uses the bulk list form only. Check order is
// input first, binary second (Batch 3 most-specific-reason
// rule).
// TLSXArgs builds the tlsx argv (batch08). Live lab 16 Dec:
// tlsx has NO -rl flag ("flag provided but not defined: -rl")
// and -san cannot combine with other probes ("san or cn flag
// cannot be used with other probes") -- the old argv carried
// both defects, so every tlsx run FTL'd. SANs ride in the
// plain -json record. Pins: -c 5 concurrency (vendor default
// 300), -retry 1 (default 3), -timeout 5, -duc.
func TLSXArgs(path, hostsFile string) []string {
	return []string{path, "-l", hostsFile, "-silent", "-json",
		"-tv", "-cipher", "-duc", "-c", "5", "-retry", "1", "-timeout", "5"}
}

func RunTLSX(inv discovery.Inventory, s *core.Scope, bases []string, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	hosts := tlsHosts(inv, s, bases, maxTLSXHosts)
	if len(hosts) == 0 {
		return discovery.ToolStatus{Tool: "tlsx", Found: false, Ran: false,
			Note: "tlsx: no in-scope HTTPS hosts to probe"}
	}
	path, _, ok := tools.Resolve("tlsx")
	if !ok {
		return discovery.ToolStatus{Tool: "tlsx", Found: false, Ran: false,
			Note: "tlsx not installed - run `shikari tools install tlsx`"}
	}
	hostsFile, err := writeLinesTemp("shikari-tlsx-*.txt", hosts)
	if err != nil {
		return discovery.ToolStatus{Tool: "tlsx", Found: true, Ran: false,
			Note: "tlsx: cannot make hosts file: " + err.Error()}
	}
	defer os.Remove(hostsFile)
	argv := TLSXArgs(path, hostsFile)
	out, _, timedOut, runErr := runReconWithStrategy("", tlsxTimeout, -1, strat, argv...)
	if timedOut {
		return discovery.ToolStatus{Tool: "tlsx", Found: true, Ran: true,
			Note: "tlsx timed out after " + tlsxTimeout.String()}
	}
	if runErr != nil {
		return discovery.ToolStatus{Tool: "tlsx", Found: true, Ran: true,
			Note: fmt.Sprintf("tlsx failed: %v", runErr)}
	}
	// batch08: re-check output hosts against the input set.
	inputSet := map[string]bool{}
	for _, h := range hosts {
		inputSet[strings.ToLower(h)] = true
	}
	var results []TLSXResult
	for _, r := range parseTLSX(out) {
		r.Host = strings.ToLower(r.Host)
		// phase374 B6: OOS SANs never stored as assets.
		var sans []string
		for _, san := range r.SANs {
			san = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(san, "*.")))
			if s != nil && s.HostAllowed(san) {
				sans = append(sans, san)
			}
		}
		r.SANs = sans
		// NEXT125: input hosts are host:port, tlsx reports
		// host + port separately -- match either shape, else
		// answered probes drop as "0 hosts answered".
		if inputSet[r.Host] || (r.Port > 0 && inputSet[r.Host+":"+strconv.Itoa(r.Port)]) {
			results = append(results, r)
		}
	}
	sum := TLSXSummary{Tool: "tlsx", Found: true, Ran: true, Hosts: results}
	if len(results) == 0 {
		sum.Note = "tlsx: 0 hosts answered a TLS probe"
	} else {
		weak := 0
		for _, r := range results {
			if strings.HasPrefix(r.TLSVersion, "tls1") && r.TLSVersion != "tls12" && r.TLSVersion != "tls13" {
				weak++
			}
		}
		sum.Note = fmt.Sprintf("tlsx: %d host(s) probed (%d with a pre-1.2 TLS version — hints only, see tlsx.json)", len(results), weak)
	}
	if err := writeReconSummary(outDir, "tlsx.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "tlsx", Found: true, Ran: true,
			Note: "tlsx: cannot write tlsx.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "tlsx", Found: true, Ran: true, Note: sum.Note}
}

// -------------------------------------------------------------- testssl

// TestSSLFinding is one flat-JSON finding from testssl
// --jsonfile: id + severity + finding text, with CVE/CWE when
// the check carries them. (A finding that carries a CVE is
// still only a HINT: the CVE names the check's subject, not
// necessarily a vulnerability in the target — a negative
// vulnerability check carries the same CVE.)
type TestSSLFinding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Finding  string `json:"finding"`
	CVE      string `json:"cve,omitempty"`
	CWE      string `json:"cwe,omitempty"`
}

// TestSSLSummary is testssl.json: the deep TLS audit of the
// target root. Findings are HINTS, never auto-filed.
type TestSSLSummary struct {
	Tool     string           `json:"tool"`
	Found    bool             `json:"found"`
	Ran      bool             `json:"ran"`
	Note     string           `json:"note,omitempty"`
	Host     string           `json:"host"`
	Binary   string           `json:"binary,omitempty"`
	Findings []TestSSLFinding `json:"findings"`
	Counts   map[string]int   `json:"counts_by_severity"`
	Capped   bool             `json:"capped"`
}

// parseTestSSL parses testssl --jsonfile (flat JSON): a JSON
// array of finding objects {"id", "ip", "port", "severity",
// "finding", "cve", "cwe"}. OK findings are dropped (they are
// passing checks, not findings); everything else is kept in
// file order. A truncated file (killed run) fails to parse and
// returns an error — it must never be mistaken for 0 findings.
func parseTestSSL(data []byte) ([]TestSSLFinding, map[string]int, error) {
	var raw []struct {
		ID       string `json:"id"`
		Severity string `json:"severity"`
		Finding  string `json:"finding"`
		CVE      string `json:"cve"`
		CWE      string `json:"cwe"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, nil, fmt.Errorf("testssl: unparseable --jsonfile output: %v", err)
	}
	counts := map[string]int{}
	var findings []TestSSLFinding
	for _, r := range raw {
		if r.ID == "" {
			continue
		}
		counts[r.Severity]++
		if r.Severity == "OK" {
			continue
		}
		findings = append(findings, TestSSLFinding{
			ID: r.ID, Severity: r.Severity, Finding: r.Finding, CVE: r.CVE, CWE: r.CWE,
		})
	}
	return findings, counts, nil
}

// RunTestSSL runs the deep TLS audit on the target root only
// (`testssl --jsonfile <file> --quiet <base>`, 900s) and writes
// testssl.json under outDir. ONE host per discover by design:
// the full check matrix is minutes per host, and the root is
// the TLS endpoint that matters — additional vhosts share the
// same terminator in practice. The binary resolves as
// "testssl" then "testssl.sh" (see testsslBinaries). Check
// order is input first, binary second (Batch 3
// most-specific-reason rule).
func RunTestSSL(inv discovery.Inventory, s *core.Scope, bases []string, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	// NEXT125: inventory https endpoints feed the audit too --
	// bases-only starved testssl on any target whose seed origin
	// is http but which serves a real TLS surface beside it
	// (twin 8443/9443). One host still: first https host wins.
	hosts := tlsHosts(inv, s, bases, maxTestSSLHosts)
	if len(hosts) == 0 {
		return discovery.ToolStatus{Tool: "testssl", Found: false, Ran: false,
			Note: "testssl: no in-scope HTTPS base to audit"}
	}
	lt, skip := resolveLinuxTool(testsslBinaries...)
	if skip != "" {
		return discovery.ToolStatus{Tool: "testssl", Found: false, Ran: false, Note: "testssl: " + skip}
	}
	host := hosts[0]
	// testssl takes a URI as its target (host|host:port|URL);
	// the https base URL is the exact form.
	target := ""
	for _, b := range bases {
		if u, err := url.Parse(b); err == nil && u.Scheme == "https" && u.Host == host {
			target = b
			break
		}
	}
	if target == "" {
		for _, ep := range inv.Endpoints {
			if u, err := url.Parse(ep.URL); err == nil && u.Scheme == "https" && u.Host == host {
				target = ep.URL
				break
			}
		}
	}
	if target == "" {
		target = "https://" + host
	}
	tmp, err := os.MkdirTemp("", "shikari-testssl-*")
	if err != nil {
		return discovery.ToolStatus{Tool: "testssl", Found: true, Ran: false,
			Note: "testssl: cannot make temp dir: " + err.Error()}
	}
	defer os.RemoveAll(tmp)
	outFile := filepath.Join(tmp, "testssl.json")
	// --warnings batch: never wait for a confirming keypress in
	// an unattended run (batch04; upstream testssl docs).
	argv := []string{"--jsonfile", lt.path(outFile), "--quiet", "--warnings", "batch", target}
	_, _, timedOut, runErr := runResolvedToolStrat(lt, testsslTimeout, -1, strat, argv...)
	if timedOut {
		return discovery.ToolStatus{Tool: "testssl", Found: true, Ran: true,
			Note: "testssl timed out after " + testsslTimeout.String() + " on " + target + " (deep audit unfinished — see testssl.json if it was written)"}
	}
	// testssl exit status is 1+n for ambiguous/error outcomes and
	// a parseable --jsonfile can still exist: read the report
	// first, fail only when no parseable report was written.
	data, err := os.ReadFile(outFile)
	if err != nil || len(data) == 0 {
		if runErr != nil {
			return discovery.ToolStatus{Tool: "testssl", Found: true, Ran: true,
				Note: fmt.Sprintf("testssl failed on %s: %v (no --jsonfile output)", target, runErr)}
		}
		return discovery.ToolStatus{Tool: "testssl", Found: true, Ran: true,
			Note: "testssl: no --jsonfile output for " + target}
	}
	findings, counts, err := parseTestSSL(data)
	if err != nil {
		return discovery.ToolStatus{Tool: "testssl", Found: true, Ran: true,
			Note: err.Error()}
	}
	// phase374 B6: severity-sort before cap; INFO never truncates CRITICAL.
	sort.SliceStable(findings, func(i, j int) bool {
		rank := map[string]int{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "WARN": 4, "INFO": 5}
		ri, rj := 6, 6
		if v, ok := rank[findings[i].Severity]; ok {
			ri = v
		}
		if v, ok := rank[findings[j].Severity]; ok {
			rj = v
		}
		return ri < rj
	})
	// phase374 B6: severity-sort before cap; INFO never truncates CRITICAL.
	sort.SliceStable(findings, func(i, j int) bool {
		rank := map[string]int{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "WARN": 4, "INFO": 5}
		ri, rj := 6, 6
		if v, ok := rank[findings[i].Severity]; ok {
			ri = v
		}
		if v, ok := rank[findings[j].Severity]; ok {
			rj = v
		}
		return ri < rj
	})
	stored, capped := capStoredFindings(findings, 200)
	sum := TestSSLSummary{Tool: "testssl", Found: true, Ran: true, Host: host,
		Binary: lt.name, Findings: stored, Counts: counts, Capped: capped}
	// INFO/WARN are not findings above OK in severity terms;
	// count LOW+ separately so the note never overstates.
	lowPlus := counts["LOW"] + counts["MEDIUM"] + counts["HIGH"] + counts["CRITICAL"]
	sum.Note = fmt.Sprintf("testssl: %s — %d LOW+ finding(s) (%d LOW, %d MEDIUM, %d HIGH, %d CRITICAL; %d INFO, %d WARN) — hints only, see testssl.json",
		host, lowPlus, counts["LOW"], counts["MEDIUM"], counts["HIGH"], counts["CRITICAL"], counts["INFO"], counts["WARN"])
	if runErr != nil {
		sum.Note += fmt.Sprintf(" (testssl exited non-zero: %v — report still parsed)", runErr)
	}
	if capped {
		sum.Note += " (findings stored capped at 200)"
	}
	if err := writeReconSummary(outDir, "testssl.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "testssl", Found: true, Ran: true,
			Note: "testssl: cannot write testssl.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "testssl", Found: true, Ran: true, Note: sum.Note}
}

// LoadTestSSLCandidates reads discovery/testssl.json and routes
// HIGH/CRITICAL findings as candidates (hints labelled, Low
// confidence: testssl id/severity is a check result, not proof
// of exploitability). MEDIUM and below stay context in the
// summary. Missing file is an error skip, like openssl/subjack.
func LoadTestSSLCandidates(runDir string, start int) ([]core.Candidate, error) {
	data, err := os.ReadFile(filepath.Join(runDir, "discovery", "testssl.json"))
	if err != nil {
		return nil, fmt.Errorf("testssl: no discovery/testssl.json (%w) — run `shikari discover` first", err)
	}
	var sum TestSSLSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		return nil, fmt.Errorf("testssl: discovery/testssl.json is not valid JSON: %w", err)
	}
	var cands []core.Candidate
	for _, f := range sum.Findings {
		sev := strings.ToUpper(f.Severity)
		if sev != "HIGH" && sev != "CRITICAL" {
			continue
		}
		outSev := "Medium"
		if sev == "CRITICAL" {
			outSev = "High"
		}
		title := fmt.Sprintf("testssl: %s %s on %s (candidate)", sev, f.ID, sum.Host)
		if len(title) > 120 {
			title = title[:117] + "..."
		}
		proof := fmt.Sprintf("tool=testssl host=%s id=%s severity=%s", sum.Host, f.ID, sev)
		if f.CVE != "" {
			proof += " cve=" + f.CVE
		}
		if f.CWE != "" {
			proof += " cwe=" + f.CWE
		}
		proof += " finding=" + tailString(f.Finding, 200) + " (candidate — testssl hint only; validate/manual re-check required, never filed on this alone)"
		cands = append(cands, core.Candidate{
			ID: fmt.Sprintf("EV-TESTSSL-%03d", start+len(cands)+1), Module: "tools_testssl",
			Title: title, URL: "https://" + sum.Host, Severity: outSev, Confidence: "Low",
			OWASP: "A02", CWE: "CWE-327", Proof: proof,
		})
		if len(cands) >= 20 {
			break
		}
	}
	return cands, nil
}

// capStoredFindings caps a findings list like capStored does
// for string lists.
func capStoredFindings(in []TestSSLFinding, capN int) ([]TestSSLFinding, bool) {
	if len(in) <= capN {
		return in, false
	}
	return in[:capN], true
}

// -------------------------------------------------------------- sslscan

// SSLScanResult is one host's fast TLS pass: the protocol
// versions the server accepts, the ciphers it negotiates, and
// the heartbleed verdicts per version.
type SSLScanResult struct {
	Host       string   `json:"host"`
	IP         string   `json:"ip,omitempty"`
	Port       int      `json:"port,omitempty"`
	Protocols  []string `json:"protocols_enabled"`
	Ciphers    []string `json:"ciphers"`
	Heartbleed []string `json:"heartbleed,omitempty"`
}

// SSLScanSummary is sslscan.json: the fast TLS pass per host.
// Hints only, like testssl.
type SSLScanSummary struct {
	Tool    string          `json:"tool"`
	Found   bool            `json:"found"`
	Ran     bool            `json:"ran"`
	Note    string          `json:"note,omitempty"`
	Results []SSLScanResult `json:"results"`
}

// parseSSLScan parses sslscan --xml output. The schema drifted
// between sslscan 1.x and 2.x (attribute names host vs site,
// element shapes), so the parser walks the XML token stream
// and collects by ELEMENT NAME, not by a fixed struct:
//   - <ssltest site|host=... ip=... port=...> opens a host.
//   - <ssl version=... enabled=1/> / <tls version=...
//     enabled=1/> inside <protocols> marks an enabled version.
//   - <cipher sslversion|tlsversion|version=... cipher|name=...
//     bits=.../> records an accepted cipher.
//   - <heartbleed sslversion=... vulnerable=1/> records a
//     vulnerable version (vulnerable=0 is a pass, not stored).
//
// Unknown elements (certificate detail, renegotiation,
// compression, fallback) are ignored — tlsx already covers
// certificate detail. A document with no <ssltest> at all is
// an error, never 0 results.
func parseSSLScan(data []byte) ([]SSLScanResult, error) {
	dec := xml.NewDecoder(strings.NewReader(string(data)))
	var results []SSLScanResult
	var cur *SSLScanResult
	seenCipher := map[string]bool{}
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		attr := func(name string) string {
			for _, a := range start.Attr {
				if a.Name.Local == name {
					return a.Value
				}
			}
			return ""
		}
		switch start.Name.Local {
		case "ssltest":
			host := attr("site")
			if host == "" {
				host = attr("host")
			}
			if host == "" {
				host = attr("ip")
			}
			if host == "" {
				continue
			}
			results = append(results, SSLScanResult{Host: host, IP: attr("ip")})
			cur = &results[len(results)-1]
			fmt.Sscanf(attr("port"), "%d", &cur.Port)
			seenCipher = map[string]bool{}
		case "protocol":
			// sslscan 2.x real shape (batch04, verified upstream
			// sample): <protocol type="tls" version="1.2"
			// enabled="1"/> / type="ssl" version="3".
			if cur == nil || attr("version") == "" {
				continue
			}
			if attr("enabled") == "1" || strings.EqualFold(attr("enabled"), "true") {
				name := "TLSv" + attr("version")
				if strings.EqualFold(attr("type"), "ssl") {
					name = "SSLv" + attr("version")
				}
				cur.Protocols = append(cur.Protocols, name)
			}
		case "ssl", "tls":
			if cur == nil {
				continue
			}
			// A <ssl>/<tls> element is a protocol row only
			// when it carries a version attribute (the
			// <ssltest> wrapper and <ciphers> children do not
			// share this shape — but a bare <cipher> row is
			// handled by its own case below).
			ver := attr("version")
			if ver == "" {
				continue
			}
			if attr("enabled") == "1" || strings.EqualFold(attr("enabled"), "true") {
				name := "SSLv" + ver
				if start.Name.Local == "tls" {
					name = "TLSv" + ver
				}
				cur.Protocols = append(cur.Protocols, name)
			}
		case "cipher":
			if cur == nil {
				continue
			}
			ver := attr("sslversion")
			if ver == "" {
				ver = attr("tlsversion")
			}
			if ver == "" {
				ver = attr("version")
			}
			name := attr("cipher")
			if name == "" {
				name = attr("name")
			}
			if name == "" {
				continue
			}
			// --failed rows carry status="rejected": a rejected
			// cipher is not an accepted cipher (batch04).
			if strings.EqualFold(attr("status"), "rejected") {
				continue
			}
			entry := name
			if ver != "" {
				entry = ver + " " + name
			}
			if bits := attr("bits"); bits != "" {
				entry += " (" + bits + " bits)"
			}
			if !seenCipher[entry] {
				seenCipher[entry] = true
				cur.Ciphers = append(cur.Ciphers, entry)
			}
		case "heartbleed":
			if cur == nil {
				continue
			}
			if attr("vulnerable") == "1" || strings.EqualFold(attr("vulnerable"), "true") {
				ver := attr("sslversion")
				if ver == "" {
					ver = attr("tlsversion")
				}
				cur.Heartbleed = append(cur.Heartbleed, ver)
			}
		}
	}
	if len(results) == 0 {
		return nil, fmt.Errorf("sslscan: no <ssltest> in --xml output")
	}
	return results, nil
}

// runSSLScanHost runs `sslscan --xml=<file> --no-colour
// <host[:port]>` once. The target is a bare host, NOT a URL.
func runSSLScanHost(lt linuxTool, host string, strat *strategy.Strategy) (SSLScanResult, error) {
	tmp, err := os.MkdirTemp("", "shikari-sslscan-*")
	if err != nil {
		return SSLScanResult{}, fmt.Errorf("sslscan: cannot make temp dir: %w", err)
	}
	defer os.RemoveAll(tmp)
	outFile := filepath.Join(tmp, "sslscan.xml")
	argv := []string{"--xml=" + lt.path(outFile), "--no-colour", "--sleep=200", host} // --sleep ms between connections = 5/s budget (batch04)
	_, _, timedOut, runErr := runResolvedToolStrat(lt, sslscanTimeout, -1, strat, argv...)
	if timedOut {
		return SSLScanResult{}, fmt.Errorf("sslscan timed out after %s on %s", sslscanTimeout, host)
	}
	if runErr != nil {
		return SSLScanResult{}, fmt.Errorf("sslscan failed on %s: %v", host, runErr)
	}
	data, err := os.ReadFile(outFile)
	if err != nil || len(data) == 0 {
		return SSLScanResult{}, fmt.Errorf("sslscan: no --xml output for %s", host)
	}
	results, err := parseSSLScan(data)
	if err != nil {
		return SSLScanResult{}, err
	}
	return results[0], nil
}

// RunSSLScan runs the FAST TLS pass (sslscan) on up to
// maxSSLScanHosts in-scope HTTPS hosts and writes sslscan.json
// under outDir. Fast because it is one sweep per host — the
// deep audit is testssl's job (see the package comment). Check
// order is input first, binary second (Batch 3
// most-specific-reason rule).
func RunSSLScan(inv discovery.Inventory, s *core.Scope, bases []string, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	hosts := tlsHosts(inv, s, bases, maxSSLScanHosts)
	if len(hosts) == 0 {
		return discovery.ToolStatus{Tool: "sslscan", Found: false, Ran: false,
			Note: "sslscan: no in-scope HTTPS hosts to scan"}
	}
	lt, skip := resolveLinuxTool("sslscan")
	if skip != "" {
		return discovery.ToolStatus{Tool: "sslscan", Found: false, Ran: false, Note: "sslscan: " + skip}
	}
	sum := SSLScanSummary{Tool: "sslscan", Found: true}
	var failures []string
	for _, h := range hosts {
		r, err := runSSLScanHost(lt, h, strat)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		sum.Results = append(sum.Results, r)
	}
	if len(sum.Results) == 0 {
		return discovery.ToolStatus{Tool: "sslscan", Found: true, Ran: false,
			Note: "sslscan: every host failed: " + strings.Join(failures, "; ")}
	}
	sum.Ran = true
	weak := 0
	for _, r := range sum.Results {
		for _, p := range r.Protocols {
			if p == "SSLv2" || p == "SSLv3" || p == "TLSv1.0" || p == "TLSv1.1" {
				weak++
			}
		}
	}
	weakCipher, heartbleed := 0, 0
	for _, r := range sum.Results {
		heartbleed += len(r.Heartbleed)
		for _, c := range r.Ciphers {
			uc := strings.ToUpper(c)
			if strings.Contains(uc, "RC4") || strings.Contains(uc, "3DES") || strings.Contains(uc, "DES-CBC") || strings.Contains(uc, "NULL") || strings.Contains(uc, "EXPORT") || strings.Contains(uc, "MD5") {
				weakCipher++
			}
		}
	}
	sum.Note = fmt.Sprintf("sslscan: %d host(s) scanned (%d weak protocol(s), %d weak cipher(s), %d heartbleed-vulnerable version(s) - hints only, see sslscan.json)", len(sum.Results), weak, weakCipher, heartbleed)
	if len(failures) > 0 {
		sum.Note += "; failed hosts: " + strings.Join(failures, "; ")
	}
	if err := writeReconSummary(outDir, "sslscan.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "sslscan", Found: true, Ran: true,
			Note: "sslscan: cannot write sslscan.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "sslscan", Found: true, Ran: true, Note: sum.Note}
}

// ----------------------------------------------------------------- nikto

// NiktoFinding is one entry of nikto's JSON vulnerabilities
// array. id is the OSVDB id in nikto 2.6+ ("id") and older
// builds ("osvdb"); the parser accepts both, as a number or a
// string. An entry with no id at all never becomes a candidate
// (the task's rule: only issues with a concrete Nikto finding
// id count).
type NiktoFinding struct {
	ID         string `json:"id"`
	Method     string `json:"method,omitempty"`
	URL        string `json:"url,omitempty"`
	Msg        string `json:"msg,omitempty"`
	References string `json:"references,omitempty"`
}

// NiktoSummary is nikto.json: the scan per base plus the
// candidate count. The candidates themselves live in
// candidates.json (module tools_nikto).
type NiktoSummary struct {
	Tool       string         `json:"tool"`
	Found      bool           `json:"found"`
	Ran        bool           `json:"ran"`
	Note       string         `json:"note,omitempty"`
	Findings   []NiktoFinding `json:"findings"`
	Candidates int            `json:"candidates"`
	Capped     bool           `json:"capped"`
}

// niktoHost is one host object in a nikto -Format json report
// (array form: one per scanned host; object form: the single host).
type niktoHost struct {
	Vulnerabilities []map[string]any `json:"vulnerabilities"`
}

// parseNikto parses a nikto -Format json report. nikto 2.6.1
// emits a top-level ARRAY of host objects ([{"host", "ip",
// "port", "banner", "vulnerabilities": [{id|osvdb, method,
// url, msg, references}]}] — proven live 2026-11-27, when the
// object-only unmarshal failed with "cannot unmarshal array").
// A single host OBJECT is kept as fallback. references may be
// a string, a list, or an object — it is normalised to a
// string. Entries with no usable id or an empty msg are
// dropped: without an id the finding cannot be re-checked, and
// without a msg there is nothing to report. An unparseable
// report is an error, never 0 findings — a report file that
// exists but does not parse must not be reported as a clean
// scan.
func parseNikto(data []byte) ([]NiktoFinding, error) {
	var hosts []niktoHost
	if err := json.Unmarshal(data, &hosts); err != nil {
		var single niktoHost
		if err := json.Unmarshal(data, &single); err != nil {
			return nil, fmt.Errorf("nikto: unparseable -Format json output: %v", err)
		}
		hosts = []niktoHost{single}
	}
	var out []NiktoFinding
	seen := map[string]bool{}
	for _, h := range hosts {
		for _, v := range h.Vulnerabilities {
			id := ""
			for _, k := range []string{"id", "osvdb"} {
				switch val := v[k].(type) {
				case float64:
					if val != 0 {
						id = fmt.Sprintf("%.0f", val)
					}
				case string:
					if strings.TrimSpace(val) != "" && strings.TrimSpace(val) != "0" {
						id = strings.TrimSpace(val)
					}
				}
				if id != "" {
					break
				}
			}
			msg, _ := v["msg"].(string)
			msg = strings.TrimSpace(msg)
			if id == "" || msg == "" {
				continue
			}
			method, _ := v["method"].(string)
			u, _ := v["url"].(string)
			key := strings.Join([]string{id, method, u, msg}, "\n")
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, NiktoFinding{
				ID: id, Method: strings.TrimSpace(method), URL: strings.TrimSpace(u),
				Msg: msg, References: normaliseRefs(v["references"]),
			})
		}
	}
	return out, nil
}

// normaliseRefs turns a nikto references value (string, list
// or object) into one string.
func normaliseRefs(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(t)
	case []any:
		var parts []string
		for _, item := range t {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				parts = append(parts, strings.TrimSpace(s))
			}
		}
		return strings.Join(parts, ", ")
	case map[string]any:
		var parts []string
		for k, item := range t {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				parts = append(parts, k+": "+strings.TrimSpace(s))
			}
		}
		sort.Strings(parts)
		return strings.Join(parts, ", ")
	default:
		return fmt.Sprintf("%v", v)
	}
}

// niktoOldArgv is the NEXT12 fallback argv for nikto <2.5
// (no -Format json; lab 2.1.5 rejected the seeded argv with
// "Invalid output format", exit 0, no report -- a failed row,
// not a scan). Old tuning is AND semantics (every char must
// be in the item's tuning string, nikto_core.plugin
// set_scan_items), so "123b" selects only 21 checks; the
// exclusion form x4567890ac keeps exactly the intended
// categories 1/2/3/b (interesting/misconfig/info/software-id)
// and excludes injection/RFI/DoS/cmd/SQLi/upload/auth/source
// -inclusion. Lab 26 Dec 2026 twin: 2989 checks loaded, 2888
// requests, 6 items, XML report parsed below. -Pause 0.2 and
// -ask no -nointeractive unchanged.
func niktoOldArgv(base, outFile string) []string {
	return []string{"-h", base, "-Format", "xml", "-o", outFile, "-Pause", "0.2", "-ask", "no", "-nointeractive", "-Tuning", "x4567890ac"}
}

type niktoXMLScan struct {
	Details []struct {
		Items []struct {
			ID          string `xml:"id,attr"`
			OSVDBID     string `xml:"osvdbid,attr"`
			Method      string `xml:"method,attr"`
			Description string `xml:"description"`
			URI         string `xml:"uri"`
		} `xml:"item"`
	} `xml:"scandetails"`
}

// parseNiktoXML parses a nikto 2.1.x -Format xml report
// (<niktoscan><scandetails><item id osvdbid method>
// <description/><uri/></item>). Same contract as parseNikto:
// entries with no concrete id or empty msg are dropped, an
// unparseable report is an error, never 0 findings. The
// item id (e.g. 999100 header, 999972 httpoptions) is the
// concrete id; osvdbid is 0 on old builds and only a
// fallback reference.
func parseNiktoXML(data []byte) ([]NiktoFinding, error) {
	var scan niktoXMLScan
	if err := xml.Unmarshal(data, &scan); err != nil {
		return nil, fmt.Errorf("nikto: unparseable -Format xml output: %v", err)
	}
	var out []NiktoFinding
	seen := map[string]bool{}
	for _, d := range scan.Details {
		for _, it := range d.Items {
			id := strings.TrimSpace(it.ID)
			if id == "" || id == "0" {
				id = strings.TrimSpace(it.OSVDBID)
			}
			msg := strings.TrimSpace(it.Description)
			if id == "" || id == "0" || msg == "" {
				continue
			}
			method := strings.TrimSpace(it.Method)
			u := strings.TrimSpace(it.URI)
			key := strings.Join([]string{id, method, u, msg}, "\n")
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, NiktoFinding{ID: id, Method: method, URL: u, Msg: msg})
		}
	}
	return out, nil
}

// runNiktoBase runs nikto once and returns parsed findings.
// Batch04 pins: -Pause 0.2 (seconds delay = 5 req/s budget; the
// old argv ran at vendor speed), -ask no -nointeractive (never
// prompt / never submit scan data unattended), and explicit
// -Tuning 123bde (interesting files, misconfig/default files,
// info disclosure, software ID, web service, admin console).
// Default tuning ALSO runs injection/XSS, file-upload, DoS,
// command-exec, SQLi and auth-bypass categories — those belong
// to their own hunters/gates, so they are excluded here, not
// silently inherited. No -mutate, no -evasion.
func runNiktoBase(lt linuxTool, base string, strat *strategy.Strategy) ([]NiktoFinding, error) {
	tmp, err := os.MkdirTemp("", "shikari-nikto-*")
	if err != nil {
		return nil, fmt.Errorf("nikto: cannot make temp dir: %w", err)
	}
	defer os.RemoveAll(tmp)
	// NEXT12: capability probe BEFORE launch. Old nikto
	// (<2.5, no json) gets the XML fallback argv instead of
	// dying argv-rejected; the probe is the same one the
	// failure path used, just moved ahead of the exec so no
	// failed journal row is minted for a scan that can run.
	oldNikto := false
	if !lt.viaWSL && len(lt.argv) > 0 {
		oldNikto = tools.CapabilityError("nikto", lt.argv[0]) != ""
	}
	outFile := filepath.Join(tmp, "nikto.json")
	argv := []string{"-h", base, "-Format", "json", "-o", lt.path(outFile), "-Pause", "0.2", "-ask", "no", "-nointeractive", "-Tuning", "123bde"}
	timeout := niktoTimeout
	if oldNikto {
		outFile = filepath.Join(tmp, "nikto.xml")
		argv = niktoOldArgv(base, lt.path(outFile))
		timeout = niktoOldTimeout
	}
	out, _, timedOut, runErr := runResolvedToolStrat(lt, timeout, -1, strat, argv...)
	if timedOut {
		return nil, fmt.Errorf("nikto timed out after %s on %s", timeout, base)
	}
	// Lane suitefix-C: old nikto (2.1.5) has no json format.
	if strings.Contains(string(out), "Invalid output format") {
		return nil, fmt.Errorf("nikto: old nikto without the json output format (-Format json needs nikto 2.5+) on %s — install a current nikto; scan not run", base)
	}
	if runErr != nil {
		return nil, fmt.Errorf("nikto failed on %s: %v", base, runErr)
	}
	data, err := os.ReadFile(outFile)
	if err != nil || len(data) == 0 {
		// Old nikto exits 0, writes "Invalid output format"
		// to stderr (not captured in out) and no report;
		// probe capability on this failure path only, so a
		// working/fake nikto never pays the extra exec.
		if !lt.viaWSL && len(lt.argv) > 0 {
			if why := tools.CapabilityError("nikto", lt.argv[0]); why != "" {
				return nil, fmt.Errorf("nikto: %s (scan not run on %s)", why, base)
			}
		}
		return nil, fmt.Errorf("nikto: no -Format json output for %s", base)
	}
	if oldNikto {
		return parseNiktoXML(data)
	}
	return parseNikto(data)
}

// niktoCandidates turns nikto findings into candidates: module
// tools_nikto, Severity Low, Confidence Medium — nikto findings
// are server-misconfiguration HINTS (headers, default files,
// outdated banners), never auto-filed findings. OWASP A05 /
// CWE-200 is the honest bucket for the class; the proof carries
// the concrete nikto id + msg + URL so the hunter re-classifies
// per finding. Only findings with a concrete id reach here
// (parseNikto enforces it).
func niktoCandidates(base string, findings []NiktoFinding, start int) []core.Candidate {
	var cands []core.Candidate
	baseURL, _ := url.Parse(base)
	for _, f := range findings {
		u := base
		if f.URL != "" {
			if ref, err := url.Parse(f.URL); err == nil && ref.IsAbs() {
				// Absolute finding URL on another host is out of
				// scope: never emit it as a candidate.
				if baseURL == nil || !strings.EqualFold(ref.Host, baseURL.Host) {
					continue
				}
				u = f.URL
			} else if err == nil && baseURL != nil {
				u = baseURL.ResolveReference(ref).String()
			} else {
				u = strings.TrimSuffix(base, "/") + f.URL
			}
		}
		title := "nikto: " + f.Msg
		if r := []rune(title); len(r) > 120 {
			title = string(r[:117]) + "..."
		}
		proof := fmt.Sprintf("nikto id=%s method=%s url=%s msg=%s", f.ID, f.Method, u, f.Msg)
		if f.References != "" {
			proof += " references=" + f.References
		}
		proof += " (candidate — nikto hint, requires validation, not a finding)"
		cands = append(cands, core.Candidate{
			ID:         fmt.Sprintf("EV-NIKTO-%03d", start+len(cands)+1),
			Module:     "tools_nikto",
			Title:      title,
			URL:        u,
			Severity:   "Low",
			Confidence: "Medium",
			OWASP:      "A05",
			CWE:        "CWE-200",
			Proof:      proof,
		})
	}
	return cands
}

// RunNikto scans each crawl base with nikto (payload-gated —
// nikto sends thousands of signature probes) and returns the
// findings as candidates plus a skip string. One run per base,
// capped at maxNiktoBases; candidates capped at maxNiktoStored.
// A nikto.json summary is written under outDir (the hunt run
// dir) when at least one base ran.
func RunNikto(s *core.Scope, bases []string, payloads bool, outDir string, strat *strategy.Strategy) ([]core.Candidate, string, error) {
	if !payloads {
		return nil, "nikto needs --payloads --approve payloads (it sends signature probes)", nil
	}
	lt, skip := resolveLinuxTool("nikto")
	if skip != "" {
		return nil, "nikto: " + skip, nil
	}
	// Defense in depth (batch04): scope-filter here too, not
	// only at the caller.
	var inScope []string
	for _, b := range bases {
		if u, err := url.Parse(b); err == nil && u.Host != "" &&
			(u.Scheme == "http" || u.Scheme == "https") &&
			(s == nil || s.HostAllowed(u.Hostname())) {
			inScope = append(inScope, b)
		}
	}
	cappedBases := inScope
	capped := false
	if len(cappedBases) > maxNiktoBases {
		cappedBases = cappedBases[:maxNiktoBases]
		capped = true
	}
	if len(cappedBases) == 0 {
		return nil, "nikto: no in-scope bases to scan", nil
	}
	sum := NiktoSummary{Tool: "nikto", Found: true, Capped: capped}
	var cands []core.Candidate
	var failures []string
	ranBases := 0
	for _, b := range cappedBases {
		findings, err := runNiktoBase(lt, b, strat)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		ranBases++
		sum.Findings = append(sum.Findings, findings...)
		// Candidates are built per base, in the loop: a
		// finding's URL needs the base it came from, and the
		// summary's flat list loses that association.
		if len(cands) < maxNiktoStored {
			take := findings
			if room := maxNiktoStored - len(cands); len(take) > room {
				take = take[:room]
			}
			cands = append(cands, niktoCandidates(b, take, len(cands))...)
		}
	}
	if ranBases == 0 {
		return nil, "nikto: every base failed: " + strings.Join(failures, "; "), nil
	}
	stored, storeCapped := capStoredNikto(sum.Findings, maxNiktoStored)
	sum.Findings = stored
	sum.Capped = sum.Capped || storeCapped
	sum.Ran = true
	sum.Candidates = len(cands)
	if len(sum.Findings) == 0 {
		sum.Note = fmt.Sprintf("nikto: %d base(s) scanned, 0 findings", ranBases)
	} else {
		sum.Note = fmt.Sprintf("nikto: %d base(s) scanned, %d finding(s) (%d candidate(s)) — hints only, see nikto.json", ranBases, len(sum.Findings), len(cands))
	}
	if capped {
		sum.Note += fmt.Sprintf(" (bases capped at %d)", maxNiktoBases)
	}
	if sum.Capped {
		sum.Note += fmt.Sprintf(" (stored capped at %d)", maxNiktoStored)
	}
	if len(failures) > 0 {
		sum.Note += "; failed bases: " + strings.Join(failures, "; ")
	}
	if err := writeReconSummary(outDir, "nikto.json", sum); err != nil {
		return cands, "nikto: cannot write nikto.json: " + err.Error(), nil
	}
	return cands, "", nil
}

// capStoredNikto caps a nikto findings list like capStored does
// for string lists.
func capStoredNikto(in []NiktoFinding, capN int) ([]NiktoFinding, bool) {
	if len(in) <= capN {
		return in, false
	}
	return in[:capN], true
}

// ---------------------------------------------------------------- wpscan

// WPScanFinding is one known-vulnerability match from wpscan:
// the component (core / theme / plugin) at a detected version,
// the WPScan DB title, the fixing version and the CVE/reference
// links. Only matches with a title become candidates —
// interesting-findings and bare version rows are not vulns.
type WPScanFinding struct {
	Component string   `json:"component"`
	Version   string   `json:"version,omitempty"`
	Title     string   `json:"title"`
	FixedIn   string   `json:"fixed_in,omitempty"`
	CVEs      []string `json:"cves,omitempty"`
	Refs      []string `json:"refs,omitempty"`
}

// WPScanSummary is wpscan.json: the gate evidence, the token
// state (boolean only), the detected versions and the vuln
// matches. The candidates themselves live in candidates.json
// (module tools_wpscan).
type WPScanSummary struct {
	Tool            string          `json:"tool"`
	Found           bool            `json:"found"`
	Ran             bool            `json:"ran"`
	Note            string          `json:"note,omitempty"`
	Base            string          `json:"base,omitempty"`
	GateEvidence    string          `json:"gate_evidence,omitempty"`
	TokenConfigured bool            `json:"token_configured"`
	Enum            string          `json:"enum,omitempty"` // "vp,vt" with a token, "p,t" without (Batch 3: proves which branch ran)
	CoreVersion     string          `json:"core_version,omitempty"`
	CoreStatus      string          `json:"core_status,omitempty"`
	Findings        []WPScanFinding `json:"findings"`
	Candidates      int             `json:"candidates"`
	// phase374: tokenless inventory + quota/db honesty (quota is
	// NOT guessed - no token value is ever read to query it).
	Inventory     []string `json:"inventory,omitempty"`
	Interesting   []string `json:"interesting,omitempty"`
	QuotaNote     string   `json:"quota_note,omitempty"`
	DBNote        string   `json:"db_note,omitempty"`
	TargetURLSeen string   `json:"target_url_seen,omitempty"`
}

// hasWPScanToken reports whether a WPScan API token is
// configured, PRESENCE-ONLY, through the §3.1 chain: stored
// keys.yaml value, then WPSCAN_API_TOKEN, then either scan.yml
// holding an `api_token:` line with a non-placeholder value
// (keys.ToolConfigResolver — see credentials.go). The value
// itself is never captured, printed or stored — only the
// boolean leaves this function.
// LIMIT (documented): a token configured any other way (e.g.
// passed to a wrapper script) is not detected; the scan still
// runs and simply returns no vulnerability data, and the
// summary says so instead of claiming an all-clear.
func hasWPScanToken() bool {
	return resolvePresent("wpscan")
}

// wpPathSignals are URL path shapes that prove a WordPress
// install from the inventory alone (no live request — the
// inventory was already collected).
var wpPathSignals = []string{
	"/wp-admin/", "/wp-content/", "/wp-includes/", "/wp-json/",
	"/wp-login.php", "/xmlrpc.php", "/wp-cron.php",
}

// looksWordPress is the wpscan gate: it returns true only when
// the target is FINGERPRINTED as WordPress, from (1) the
// whatweb summary written by the discover phase
// (discovery/whatweb.json — a base whose WordPress plugin
// fired) or (2) WordPress paths in the inventory (wp-admin,
// wp-content, wp-includes, wp-json, wp-login.php, xmlrpc.php,
// wp-cron.php). It sends NO request of its own. A missing
// whatweb.json (discover never ran whatweb, or the hunt runs
// in another directory) falls through to the inventory check;
// both missing means "not fingerprinted" and wpscan NEVER runs
// blind.
func looksWordPress(inv discovery.Inventory, s *core.Scope, runDir string) (bool, string) {
	return looksWordPressFor("wpscan", inv, s, runDir)
}

// looksWordPressFor is looksWordPress naming the gated tool
// in its negative reason. NEXT13 audit: wpprobe shares this
// gate and its registry row read "wpprobe: not fingerprinted
// as WordPress ... — wpscan never runs blind", the wrong
// tool named in the one reason the user acts on.
func looksWordPressFor(tool string, inv discovery.Inventory, s *core.Scope, runDir string) (bool, string) {
	if data, err := os.ReadFile(filepath.Join(runDir, "discovery", "whatweb.json")); err == nil {
		var sum WhatWebSummary
		if err := json.Unmarshal(data, &sum); err == nil {
			for _, r := range sum.Results {
				if r.WordPress {
					return true, "whatweb fingerprinted WordPress on " + r.Base
				}
			}
		}
	}
	var example string
	n := 0
	for _, ep := range inv.Endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil || u.Host == "" {
			continue
		}
		if !s.HostAllowed(u.Hostname()) {
			continue
		}
		p := u.Path
		for _, sig := range wpPathSignals {
			if strings.HasPrefix(p, sig) || p == strings.TrimSuffix(sig, "/") {
				n++
				if example == "" {
					example = ep.URL
				}
				break
			}
		}
	}
	if n > 0 {
		return true, fmt.Sprintf("inventory holds %d WordPress path(s) (e.g. %s)", n, example)
	}
	return false, "not fingerprinted as WordPress (no WordPress plugin in discovery/whatweb.json, no wp- paths in the inventory) — " + tool + " never runs blind"
}

// parseWPScan parses a wpscan --format json report. The report
// is one object: {"target_url", "version": {"number", "status",
// "vulnerabilities": [...]}, "main_theme": {"slug", "version":
// {"number", "vulnerabilities": [...]}}, "plugins": {"<slug>":
// {"version": {"number", "vulnerabilities": [...]}}}, ...}.
// Vulnerabilities also appear directly under a component
// object (older builds), so both nestings are collected. The
// walk is generic: every object that carries a
// "vulnerabilities" array contributes its entries, with the
// component path recorded. interesting_findings, users and
// bare version rows are NOT vulnerabilities and are ignored.
// Each vuln carries title + fixed_in + references {cve, url,
// wpvulndb/wpscan}; an entry with no title is dropped. An
// unparseable report is an error, never 0 matches — a report
// that exists but does not parse must not be reported as a
// clean scan.
func parseWPScan(data []byte) (coreVersion, coreStatus string, findings []WPScanFinding, err error) {
	var top map[string]any
	if err := json.Unmarshal(data, &top); err != nil {
		return "", "", nil, fmt.Errorf("wpscan: unparseable --format json output: %v", err)
	}
	// phase374: error/aborted JSON is an error, never 0-clean.
	for _, k := range []string{"error", "scan_aborted", "aborted"} {
		if v, ok := top[k]; ok && v != nil && fmt.Sprint(v) != "" && fmt.Sprint(v) != "false" {
			return "", "", nil, fmt.Errorf("wpscan: report %s: %v", k, v)
		}
	}
	strVal := func(m map[string]any, keys ...string) string {
		for _, k := range keys {
			if v, ok := m[k]; ok {
				if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
		return ""
	}
	strList := func(v any) []string {
		var out []string
		switch t := v.(type) {
		case []any:
			for _, item := range t {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					out = append(out, strings.TrimSpace(s))
				}
			}
		case string:
			if strings.TrimSpace(t) != "" {
				out = append(out, strings.TrimSpace(t))
			}
		}
		return out
	}
	// vulnsOf returns the vulnerability entries of one component
	// object, from either nesting.
	vulnsOf := func(m map[string]any) []map[string]any {
		var out []map[string]any
		add := func(v any) {
			if arr, ok := v.([]any); ok {
				for _, item := range arr {
					if vm, ok := item.(map[string]any); ok {
						out = append(out, vm)
					}
				}
			}
		}
		add(m["vulnerabilities"])
		if ver, ok := m["version"].(map[string]any); ok {
			add(ver["vulnerabilities"])
		}
		return out
	}
	// versionOf returns the detected version string of a
	// component object (a bare string, or the version.number).
	versionOf := func(m map[string]any) string {
		if v, ok := m["version"].(string); ok {
			return strings.TrimSpace(v)
		}
		if ver, ok := m["version"].(map[string]any); ok {
			return strVal(ver, "number")
		}
		return ""
	}
	// oneVuln normalises one vulnerability entry.
	oneVuln := func(component, version string, vm map[string]any) (WPScanFinding, bool) {
		title := strVal(vm, "title")
		if title == "" {
			return WPScanFinding{}, false
		}
		f := WPScanFinding{Component: component, Version: version,
			Title: title, FixedIn: strVal(vm, "fixed_in")}
		if refs, ok := vm["references"].(map[string]any); ok {
			f.CVEs = strList(refs["cve"])
			f.Refs = strList(refs["url"])
			for _, k := range []string{"wpvulndb", "wpscan"} {
				for _, id := range strList(refs[k]) {
					f.Refs = append(f.Refs, "https://wpscan.com/vulnerability/"+id)
				}
			}
			if uuid := strVal(vm, "uuid"); uuid != "" {
				f.Refs = append(f.Refs, "https://wpscan.com/vulnerability/"+uuid)
			}
		}
		if uuid := strVal(vm, "uuid"); uuid != "" && len(f.Refs) == 0 {
			f.Refs = append(f.Refs, "https://wpscan.com/vulnerability/"+uuid)
		}
		return f, true
	}
	seen := map[string]bool{}
	addFinding := func(f WPScanFinding, ok bool) {
		if !ok {
			return
		}
		key := strings.Join([]string{f.Component, f.Title, f.FixedIn}, "\n")
		if seen[key] {
			return
		}
		seen[key] = true
		findings = append(findings, f)
	}
	if ver, ok := top["version"].(map[string]any); ok {
		coreVersion = strVal(ver, "number")
		coreStatus = strVal(ver, "status")
		for _, vm := range vulnsOf(ver) {
			f, ok := oneVuln("core", coreVersion, vm)
			addFinding(f, ok)
		}
	}
	if theme, ok := top["main_theme"].(map[string]any); ok {
		slug := strVal(theme, "slug")
		if slug == "" {
			slug = "main-theme"
		}
		for _, vm := range vulnsOf(theme) {
			f, ok := oneVuln("theme:"+slug, versionOf(theme), vm)
			addFinding(f, ok)
		}
	}
	for _, key := range []string{"plugins", "themes"} {
		kind := "plugin"
		if key == "themes" {
			kind = "theme"
		}
		if coll, ok := top[key].(map[string]any); ok {
			names := make([]string, 0, len(coll))
			for name := range coll {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				comp, ok := coll[name].(map[string]any)
				if !ok {
					continue
				}
				for _, vm := range vulnsOf(comp) {
					f, ok := oneVuln(kind+":"+name, versionOf(comp), vm)
					addFinding(f, ok)
				}
			}
		}
	}
	return coreVersion, coreStatus, findings, nil
}

// runWPScanBase runs `wpscan --url <base> --enumerate <enum>
// --format json --output <file> --no-update` once and returns
// the parsed report plus the enum that was used (so the
// summary can prove which branch ran). The --output file is
// the parse source; stdout is the fallback when the file is
// missing/empty. Exit 5 (vulnerabilities found) is tolerated —
// it is a result, not a failure.
//
// <enum> is token-aware: with an API token it is "vp,vt"
// (vulnerable-plugin/theme enumeration, which needs the API);
// without a token it is "p,t" (plugin/theme detection only).
// wpscan 4.1.0 ABORTS with exit 4 ("An API token is required
// for vulnerable plugin/theme enumeration") when --enumerate
// vp,vt runs without a token — proven live 2026-11-27 on a
// detected WordPress target — so vp,vt must never be requested
// token-less. Version detection needs no token.
//
// The token itself is never on argv: wpscanChildEnv injects
// the resolved token as WPSCAN_API_TOKEN on the child env
// only (runResolvedToolEnv). That is what makes a STORED
// token usable — a stored token flips the enum to vp,vt AND
// reaches the binary, including inside WSL (where plain env
// inheritance does not cross into the guest).
func runWPScanBase(lt linuxTool, base string, strat *strategy.Strategy) ([]byte, string, error) {
	tmp, err := os.MkdirTemp("", "shikari-wpscan-*")
	if err != nil {
		return nil, "", fmt.Errorf("wpscan: cannot make temp dir: %w", err)
	}
	defer os.RemoveAll(tmp)
	outFile := filepath.Join(tmp, "wpscan.json")
	// Token-aware enumeration (see the doc comment above):
	// vp,vt needs the WPScan API, p,t does not.
	enum := wpscanEnum()
	argv := wpscanArgv(base, enum, lt.path(outFile))
	out, _, timedOut, runErr := runResolvedToolEnvStrat(lt, wpscanTimeout, 5, wpscanChildEnv(), strat, argv...)
	if timedOut {
		return nil, "", fmt.Errorf("wpscan timed out after %s on %s", wpscanTimeout, base)
	}
	if runErr != nil {
		if tail := tailString(string(out), 200); tail != "" {
			return nil, "", fmt.Errorf("wpscan failed on %s: %v (output tail: %s)", base, runErr, tail)
		}
		return nil, "", fmt.Errorf("wpscan failed on %s: %v", base, runErr)
	}
	data, err := os.ReadFile(outFile)
	if err != nil || len(data) == 0 {
		data = out
	}
	if len(data) == 0 {
		return nil, "", fmt.Errorf("wpscan: no --format json output for %s", base)
	}
	return data, enum, nil
}

// wpscanCandidates turns WPScan vulnerability matches into
// candidates: module tools_wpscan, Severity Medium, Confidence
// Medium. Medium (not Low like nikto) because a match is a
// KNOWN-vulnerability record for the exact detected version
// (title + fixed-in version + CVE refs), not a generic
// misconfiguration hint. OWASP A06 / CWE-937 is the precise
// bucket (using components with known vulnerabilities). Every
// candidate is still a candidate — validate replays it.
func wpscanCandidates(base string, findings []WPScanFinding, start int) []core.Candidate {
	var cands []core.Candidate
	for i, f := range findings {
		title := "wpscan: " + f.Component + " — " + f.Title
		if len(title) > 140 {
			title = title[:137] + "..."
		}
		proof := fmt.Sprintf("wpscan: %s %s — %s", f.Component, f.Version, f.Title)
		if f.FixedIn != "" {
			proof += " (fixed in " + f.FixedIn + ")"
		}
		if len(f.CVEs) > 0 {
			proof += " CVE: " + strings.Join(f.CVEs, ", ")
		}
		if len(f.Refs) > 0 {
			proof += " ref: " + strings.Join(f.Refs, ", ")
		}
		proof += " (candidate — known-vuln match, requires validation, not a finding)"
		cands = append(cands, core.Candidate{
			ID:         fmt.Sprintf("EV-WPSCAN-%03d", start+i+1),
			Module:     "tools_wpscan",
			Title:      title,
			URL:        base,
			Severity:   "Medium",
			Confidence: "Medium",
			OWASP:      "A06",
			CWE:        "CWE-937",
			Proof:      proof,
		})
	}
	return cands
}

// RunWPScan scans one WordPress base with wpscan (payload-gated
// + WordPress-gated — it never runs blind) and returns the
// known-vulnerability matches as candidates plus a skip string.
// Cap 1 base per run. A wpscan.json summary is written under
// runDir (the hunt run dir) when the run happens; the summary
// records the gate evidence and whether a token was configured
// (boolean only — never the value).
func RunWPScan(s *core.Scope, inv discovery.Inventory, bases []string, payloads bool, runDir string, strat *strategy.Strategy) ([]core.Candidate, string, error) {
	if !payloads {
		return nil, "wpscan needs --payloads --approve payloads (it sends enumeration probes)", nil
	}
	gateOK, gateEvidence := looksWordPress(inv, s, runDir)
	if !gateOK {
		return nil, "wpscan: " + gateEvidence, nil
	}
	lt, skip := resolveLinuxTool("wpscan")
	if skip != "" {
		return nil, "wpscan: " + skip, nil
	}
	if len(bases) == 0 {
		return nil, "wpscan: no bases to scan", nil
	}
	// phase374 gate-to-base binding: scan the base the WP evidence
	// points at (whatweb base / inventory wp-path host), not blind
	// bases[0]. Falls back to first in-scope base.
	base := bindWPBase(inv, s, runDir, bases)
	if u, err := url.Parse(base); err != nil || u.Scheme == "" || u.Host == "" {
		return nil, "wpscan: first base is not a URL: " + base, nil
	}
	if s != nil {
		if u, err := url.Parse(base); err == nil && !s.HostAllowed(u.Hostname()) {
			return nil, "wpscan: first base is out of scope: " + base, nil
		}
	}
	token := hasWPScanToken()
	data, enum, err := runWPScanBase(lt, base, strat)
	if err != nil {
		return nil, err.Error(), nil
	}
	coreVersion, coreStatus, findings, err := parseWPScan(data)
	if err != nil {
		return nil, err.Error(), nil
	}
	stored, capped := capStoredWPScan(findings, maxWPScanStored)
	cands := wpscanCandidates(base, stored, 0)
	invList, interesting, targetSeen := wpscanInventory(data)
	sum := WPScanSummary{Tool: "wpscan", Found: true, Ran: true, Base: base,
		GateEvidence: gateEvidence, TokenConfigured: token, Enum: enum,
		CoreVersion: coreVersion, CoreStatus: coreStatus,
		Findings: stored, Candidates: len(cands),
		Inventory: invList, Interesting: interesting, TargetURLSeen: targetSeen,
		QuotaNote: "api_requests_remaining unknown (token value never read; check wpscan account) - vp,vt consumes 1+plugins+themes requests",
		DBNote:    "--no-update: local DB age unknown, results may be stale"}
	if len(findings) == 0 {
		if token {
			sum.Note = fmt.Sprintf("wpscan: %s (WordPress %s, %s) — 0 known-vulnerability matches", base, coreVersion, coreStatus)
		} else {
			sum.Note = fmt.Sprintf("wpscan: %s (WordPress %s, %s) — 0 matches, and NO API token is configured, so an empty vulnerabilities section is NOT an all-clear (vuln data comes only from the WPScan API)", base, coreVersion, coreStatus)
		}
	} else {
		sum.Note = fmt.Sprintf("wpscan: %s — %d known-vulnerability match(es) (see wpscan.json)", base, len(findings))
	}
	if capped {
		sum.Note += fmt.Sprintf(" (matches stored capped at %d)", maxWPScanStored)
	}
	if err := writeReconSummary(runDir, "wpscan.json", sum); err != nil {
		return cands, "wpscan: cannot write wpscan.json: " + err.Error(), nil
	}
	return cands, "", nil
}

// capStoredWPScan caps a wpscan findings list like capStored
// does for string lists.
func capStoredWPScan(in []WPScanFinding, capN int) ([]WPScanFinding, bool) {
	if len(in) <= capN {
		return in, false
	}
	return in[:capN], true
}

// bindWPBase picks the base matching WP evidence host/prefix.
func bindWPBase(inv discovery.Inventory, s *core.Scope, runDir string, bases []string) string {
	evidenceHosts := map[string]bool{}
	if data, err := os.ReadFile(filepath.Join(runDir, "discovery", "whatweb.json")); err == nil {
		var sum WhatWebSummary
		if json.Unmarshal(data, &sum) == nil {
			for _, r := range sum.Results {
				if r.WordPress {
					if u, err := url.Parse(r.Base); err == nil {
						evidenceHosts[strings.ToLower(u.Host)] = true
					}
				}
			}
		}
	}
	for _, ep := range inv.Endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil {
			continue
		}
		for _, sig := range wpPathSignals {
			if strings.HasPrefix(u.Path, sig) {
				evidenceHosts[strings.ToLower(u.Host)] = true
			}
		}
	}
	for _, b := range bases {
		if u, err := url.Parse(b); err == nil && evidenceHosts[strings.ToLower(u.Host)] {
			if s == nil || s.HostAllowed(u.Hostname()) {
				return b
			}
		}
	}
	return bases[0]
}

// wpscanInventory extracts plugin/theme inventory + interesting
// finding types (no usernames) and the report target_url.
func wpscanInventory(data []byte) (inventory, interesting []string, targetURL string) {
	var top map[string]any
	if json.Unmarshal(data, &top) != nil {
		return nil, nil, ""
	}
	if v, ok := top["target_url"].(string); ok {
		targetURL = v
	}
	for _, key := range []string{"plugins", "themes"} {
		if coll, ok := top[key].(map[string]any); ok {
			for name, raw := range coll {
				ver := ""
				if comp, ok := raw.(map[string]any); ok {
					if vm, ok := comp["version"].(map[string]any); ok {
						if n, ok := vm["number"].(string); ok {
							ver = n
						}
					}
				}
				inventory = append(inventory, key+":"+name+"@"+ver)
			}
		}
	}
	if arr, ok := top["interesting_findings"].([]any); ok {
		for _, item := range arr {
			if m, ok := item.(map[string]any); ok {
				typ, _ := m["type"].(string)
				toS, _ := m["to_s"].(string)
				if typ != "" {
					interesting = append(interesting, typ+": "+toS)
				}
			}
		}
	}
	sort.Strings(inventory)
	sort.Strings(interesting)
	if len(inventory) > 100 {
		inventory = inventory[:100]
	}
	if len(interesting) > 50 {
		interesting = interesting[:50]
	}
	return inventory, interesting, targetURL
}
