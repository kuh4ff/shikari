package tools

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"shikari/core/procguard"
	"strings"
	"time"
)

// verifyTimeout is how long --version/--help may take on the
// first attempt. verifyRetryTimeout is the single retry window
// after a timeout: on a quiet machine the probed binaries
// answer in 227-333ms (afrog, the slowest seen, ~9.8s), but
// under load the same binaries took 7-50s and the old fixed
// 10s probe produced 13 false "broken" verdicts (3-5 Dec
// 2026) — and Status then pruned their manifest entries. A
// timeout is therefore retried once with a 3x window, and a
// binary that still times out is reported as timed out (may
// be load), never as proven broken, and is not pruned.
const (
	verifyTimeout      = 10 * time.Second
	verifyRetryTimeout = 3 * verifyTimeout
	// probeWaitDelay bounds how long Wait may block on the
	// probe pipe after the context kills the binary: a
	// grandchild inheriting stdout (e.g. python under a .bat
	// launcher whose cmd.exe was killed) must not stall the
	// probe past its timeout.
	probeWaitDelay = 2 * time.Second
)

// VerifyResult is one tool's verification outcome.
type VerifyResult struct {
	Name    string // catalog tool name (or binary name when uncatalogued)
	Binary  string
	Path    string
	Source  string // resolution source label
	OK      bool
	Version string // first non-empty output line, "" when not OK
	Error   string // why not OK, "" when OK
	// Unsupported is true when the catalog entry cannot run on
	// this OS at all (linux-only on Windows): not broken, not
	// missing — a separate bucket so verify counts stay honest.
	Unsupported bool
	// TimedOut is true when the probe timed out on both the
	// first attempt and the longer retry: the binary may be
	// slow under load rather than broken, so callers must not
	// treat it as proven-broken (Status does not prune its
	// manifest entry).
	TimedOut bool
	// Inconclusive: exec itself was refused by the OS
	// (EPERM/EACCES, e.g. a capability-bearing binary such as
	// fping cap_net_raw=ep inside a restricted container).
	// Not proven broken, never pruned, reason named.
	Inconclusive bool
}

// runVersionProbe runs binary with --version, falling back to
// --help, within verifyTimeout per flag (plus one longer retry
// after a timeout). See runVersionProbeTimeout for the
// acceptance rules.
func runVersionProbe(path string) (string, bool, bool) {
	return runVersionProbeTimeout(path, verifyTimeout)
}

// runVersionProbeTimeout is runVersionProbe with an explicit
// per-flag timeout (tests use a short one; the retry window is
// 3x it, matching verifyRetryTimeout in production). A flag
// that TIMES OUT is retried once with the longer window —
// under load a healthy binary can need far longer than the
// first window (see verifyTimeout) — and only a second timeout
// ends the probe, reported via the timedOut return so callers
// can distinguish "too slow to tell" from proven broken.
// --help is not tried after a double timeout: both flags run
// the same binary startup, so a binary that cannot answer
// --version in either window cannot be expected to answer
// --help either, and trying it would only double the stall
// (kxss hangs on BOTH flags, plan/82 §10a). A flag that exits
// (any code) with output is judged by the exit-code rules
// below; only timeouts short-circuit/retry.
// Acceptance: exit code 0, 1 or 255 counts only when the output
// is non-empty (a silent exit is a broken binary, not a
// version). 255 is the usage-error convention of Perl scripts
// (die) and of gobuster: both print a real version/usage banner and
// then exit 255, and the old 0/1-only rule rejected them as "not
// installed" even though they run fine extracted (dnswalk,
// gobuster — plan/71 migration). Exit 2 counts ONLY when the
// output is a real usage screen (contains "usage:" or the Go
// flag package's "usage of <path>:", and at least 3 non-empty
// lines): searchsploit has no --version flag and exits 2 on
// both --version and --help while printing its full help, so
// it is a working tool; unew (prebuilt v1.0.0) likewise exits
// 2 on both flags printing only "Usage of <path>:" plus its
// flag list — the old "usage:"-only check rejected that
// screen and the install failed verification. But
// enum4linux-ng also exits
// 2 — on a one-line `cd: can't cd to /usr/share/enum4linux-ng/`
// error, a hardcoded system path, and that must stay rejected.
// A loader failure (missing .so, exit 127) and other codes
// still reject: the binary did not run, it failed to start.
// It returns the first non-empty output line.
func runVersionProbeTimeout(path string, timeout time.Duration) (string, bool, bool) {
	ver, ok, timedOut, _ := runVersionProbeArgsTimeout(path, timeout, [][]string{{"--version"}, {"--help"}})
	return ver, ok, timedOut
}

func runVersionProbeArgsTimeout(path string, timeout time.Duration, argSets [][]string) (string, bool, bool, bool) {
	for _, argSet := range argSets {
		arg := argSet[0]
		for attempt, window := range []time.Duration{timeout, 3 * timeout} {
			ctx, cancel := context.WithTimeout(context.Background(), window)
			cmd := exec.CommandContext(ctx, path, arg)
			cmd.WaitDelay = probeWaitDelay
			out, err := procguard.CombinedOutput(cmd)
			timedOut := ctx.Err() == context.DeadlineExceeded
			cancel()
			if timedOut {
				if attempt == 0 {
					continue // one longer retry (load tolerance)
				}
				return "", false, true, false
			}
			text := strings.TrimSpace(string(out))
			if text == "" {
				if err != nil && (errors.Is(err, fs.ErrPermission) || strings.Contains(err.Error(), "operation not permitted") || strings.Contains(err.Error(), "permission denied")) {
					return "", false, false, true
				}
				break // silent exit: try the next flag
			}
			if isBrokenProbeOutput(text) {
				break // loader/runtime failure is not a version
			}
			if err != nil {
				// Accept exit 0/1, plus 255 (usage-error
				// convention, see above), plus 2 with a real
				// usage screen — anything else is a failure
				// for this flag; try the next one.
				if exitErr, ok := err.(*exec.ExitError); ok {
					if code := exitErr.ExitCode(); code == 1 || code == 255 || (code == 2 && isUsageScreen(text)) {
						return firstLine(text), true, false, false
					}
				}
				break
			}
			return firstLine(text), true, false, false
		}
	}
	return "", false, false, false
}

// isUsageScreen reports whether probe output is a real usage /
// help screen rather than a one-line error. Used to tell a
// working tool that exits 2 on --help (searchsploit: full help
// screen; unew and every Go flag-package binary: "Usage of
// <path>:" + flag list, no "usage:" substring) from a broken
// one that exits 2 on a shell error
// (enum4linux-ng: `cd: can't cd to /usr/share/enum4linux-ng/`).
// The >=3 non-empty lines rule stays: a lone "Usage of x:"
// line with no flag list is not a screen.
func isUsageScreen(text string) bool {
	lower := strings.ToLower(text)
	if !strings.Contains(lower, "usage:") && !strings.Contains(lower, "usage of ") {
		return false
	}
	lines := 0
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) != "" {
			lines++
		}
	}
	return lines >= 3
}

// firstLine returns the first non-empty line of text, truncated
// to 200 characters. ANSI colour codes are stripped: several
// tools (e.g. uncover) colourise --version output, which would
// otherwise leak raw escapes into status tables.
func firstLine(text string) string {
	// NEXT23: PDCP tools (interactsh-client) open --version
	// with an ASCII-art banner; recording its first line
	// ("_ __ __") as the version poisoned installed.json in
	// the fresh-HOME OAST Yes journey. Prefer the first line
	// carrying a digit (a real version line); fall back to
	// the first line with a letter or digit.
	fallback := ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(ansiRe.ReplaceAllString(line, ""))
		if line == "" {
			continue
		}
		if len(line) > 200 {
			// NEXT38: byte-truncate UTF-8 rune beech me
			// kaat deta tha -- manifest version invalid
			// UTF-8 ban jata tha. Rune boundary par kaato.
			cut := 200
			for cut > 0 && (line[cut]&0xC0) == 0x80 {
				cut--
			}
			line = line[:cut] + "…"
		}
		if strings.ContainsAny(line, "0123456789") {
			return line
		}
		if fallback == "" && strings.ContainsAny(line, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
			fallback = line
		}
	}
	return fallback
}

// probeArgsFor returns per-tool version-probe argv. adb has no
// --version (it is `adb version`); ghidra/analyzeHeadless has
// no version flag at all and must never be GUI-launched as a
// probe (nil = BLOCKED, handled in VerifyTool).
func probeArgsFor(name, binary string) [][]string {
	switch strings.ToLower(name) {
	case "adb":
		return [][]string{{"version"}}
	case "ghidra":
		return nil
	case "hashid":
		return [][]string{{"--version"}}
	}
	if binary == "analyzeHeadless" {
		return nil
	}
	return [][]string{{"--version"}, {"--help"}}
}

// ghidraHeadlessUsageOK reports whether analyzeHeadless no-args
// output is the real usage screen (JDK check passed, main
// reached) rather than a JDK/java failure. launch.sh prints
// "ERROR: The JDK ..." / java-not-found style lines and never
// reaches the usage screen when the JDK is missing or the
// wrong major, so requiring the usage screen plus rejecting
// the broken/JDK markers keeps a broken install uncounted.
func ghidraHeadlessUsageOK(text string) bool {
	if isBrokenProbeOutput(text) {
		return false
	}
	lower := strings.ToLower(text)
	for _, marker := range []string{
		"error: the jdk",
		"jdk not found",
		"java_home is not set",
		"unsupported java version",
		"could not find a java",
		"no java runtime",
	} {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	return strings.Contains(lower, "analyzeheadless") &&
		strings.Contains(lower, "usage")
}

// runGhidraHeadlessProbe runs analyzeHeadless with no arguments
// (usage screen, no project, no GUI) with the same one-retry
// timeout discipline as the version probe. JVM startup is slow
// under load, hence the retry window.
func runGhidraHeadlessProbe(path string, timeout time.Duration) (string, bool, bool) {
	for attempt, window := range []time.Duration{timeout, 3 * timeout} {
		ctx, cancel := context.WithTimeout(context.Background(), window)
		cmd := exec.CommandContext(ctx, path)
		cmd.WaitDelay = probeWaitDelay
		cmd.Stdin = strings.NewReader("")
		out, _ := procguard.CombinedOutput(cmd)
		timedOut := ctx.Err() == context.DeadlineExceeded
		cancel()
		if timedOut {
			if attempt == 0 {
				continue
			}
			return "", false, true
		}
		text := strings.TrimSpace(string(out))
		if ghidraHeadlessUsageOK(text) {
			return "(analyzeHeadless usage OK; JDK headless check passed)", true, false
		}
		return "", false, false
	}
	return "", false, false
}

// isBrokenProbeOutput: loader/runtime failures that exit 1 with
// output are NOT a version (adb libbase.so.0, hashid
// PackageNotFoundError, apktool java missing). Counting them
// ready is the installed.json lie.
func isBrokenProbeOutput(text string) bool {
	lower := strings.ToLower(text)
	for _, marker := range []string{
		"error while loading shared libraries",
		"packagenotfounderror",
		"no package metadata was found",
		"exec: java: not found",
		"java: not found",
		"cannot open shared object",
		"no such file or directory",
		"traceback (most recent call last)",
		"importerror",
		"modulenotfounderror",
		"unicodeencodeerror",
		"cannot find module",
		// Ruby fatal errors exit 1 with output, which the
		// exit-code rule would otherwise count as a version
		// (wpscan rbconfig/URI failures counted ok, 25 Dec
		// kali9 rerun).
		"(runtimeerror)",
		"(loaderror)",
		"(nameerror)",
		"cannot load such file",
		"uninitialized constant",
		"gem::missingspecerror",
		"doesn't match executable version",
		// Java fatal: exit 1 with banner output counted as a
		// version (zaproxy java.security InternalError, 25 Dec
		// kali9 rerun).
		"exception in thread",
		"error loading java.security",
		"gemfilenotfound",
		// NEXT38: wrong-arch / loader / shell-wrapper
		// failure exit 1/255 ke saath version ban jata
		// tha (Windows binary Linux par, purana glibc,
		// .bat launcher ka "command not found"). Ye
		// binary chala hi nahi hai, version sach nahi.
		"exec format error",
		"cannot execute binary file",
		"bad cpu type in executable",
		"command not found",
		"is not recognized as an internal or external command",
		"version `glibc",
		"dyld: library not loaded",
		"library not loaded:",
		"segmentation fault",
		"panic:",
		"permission denied",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

var ansiRe = regexp.MustCompile("\x1b\\[[0-9;]*[A-Za-z]")

// ensureProbeConfigDirs creates the standard per-user config
// dir before a version probe. Some tools (secretz, 25 Dec 2026
// freshverify) mkdir ~/.config/<tool> at startup with a
// non-recursive mkdir and die "no such file or directory" on a
// fresh HOME where ~/.config itself does not exist yet — the
// binary is fine, the environment is missing a directory every
// desktop session normally creates. secretz resolves home from
// the passwd entry, ignoring $HOME, so both the os.UserConfigDir
// location and <passwd-home>/.config are ensured. Best-effort:
// a failure here never masks the probe verdict.
func ensureProbeConfigDirs() {
	seen := map[string]bool{}
	ensure := func(dir string) {
		if dir == "" || seen[dir] {
			return
		}
		seen[dir] = true
		_ = os.MkdirAll(dir, 0o755)
	}
	if dir, err := os.UserConfigDir(); err == nil {
		ensure(dir)
	}
	if u, err := user.Current(); err == nil && u.HomeDir != "" {
		ensure(filepath.Join(u.HomeDir, ".config"))
	}
}

// Verify checks one tool: the binary must exist in the bundled
// dir or on PATH (Resolve) AND run with --version or --help
// within verifyTimeout (one longer retry after a timeout),
// exit code 0 or 1 accepted only if output is non-empty. It
// returns (ok, version-line).
func Verify(name string) (bool, string) {
	res := VerifyTool(name)
	return res.OK, res.Version
}

// VerifyTool is Verify with the full result (path, source, and
// the failure reason for status output).
func VerifyTool(name string) VerifyResult {
	binary := catalogBinary(name)
	res := VerifyResult{Name: name, Binary: binary}
	var entry *Tool
	if cat, err := DefaultCatalog(); err == nil {
		entry = cat.Lookup(name)
	}
	path, source, ok := Resolve(name)
	if !ok {
		if entry != nil && !entry.SupportsCurrentOS() {
			res.Unsupported = true
			res.Error = entry.PlatformReason(runtime.GOOS) + " — " + WSLWarning()
			return res
		}
		res.Error = "not found: " + MissingNoteFor(name)
		return res
	}
	res.Path, res.Source = path, source
	ensureProbeConfigDirs()
	if entry != nil && entry.Probe == "stdin" {
		// Stdin filter (kxss, unew): healthy = silent exit 0
		// on EOF. kxss --version/--help print nothing by
		// design; unew's only flag output is an exit-2 Go
		// usage screen. Counting either broken pruned its
		// manifest entry every status / failed its install.
		if runStdinProbe(path) {
			res.OK, res.Version = true, "(stdin filter; no --version, exits cleanly on EOF)"
			return res
		}
		res.Error = fmt.Sprintf("binary at %s did not exit cleanly on stdin EOF (stdin-filter probe)", path)
		return res
	}
	if name == "ghidra" || binary == "analyzeHeadless" {
		// JDK headless check (lane kali9, 25 Dec): analyzeHeadless
		// has no --version/--help, but run with NO arguments it
		// validates the JDK (launch.sh refuses a missing/wrong
		// JDK before main) and prints its usage screen, then
		// exits without opening a project or GUI. That usage
		// screen is the probe; a JDK/java failure line is not.
		ver, good, timedOut := runGhidraHeadlessProbe(path, verifyTimeout)
		if good {
			res.OK, res.Version = true, ver
			return res
		}
		res.TimedOut = timedOut
		if timedOut {
			res.Error = fmt.Sprintf("binary at %s timed out on the analyzeHeadless no-args JDK headless check (%ds, then %ds retry) — may be slow under load, not proven broken; manifest entry kept", path, int(verifyTimeout/time.Second), int(verifyRetryTimeout/time.Second))
		} else {
			res.Error = fmt.Sprintf("binary at %s failed the analyzeHeadless no-args JDK headless check (no usage screen, or a JDK/java failure) — check the JDK in the extraction prefix / JAVA_HOME; reinstall with: shikari tools install ghidra", path)
		}
		return res
	}
	argSets := probeArgsFor(name, binary)
	if argSets == nil {
		res.Error = "BLOCKED: " + name + " (" + binary + ") has no --version/--help probe - not counted ready, never GUI-launched as a probe"
		return res
	}
	ver, good, timedOut, inconclusive := runVersionProbeArgsTimeout(path, verifyTimeout, argSets)
	if !good {
		res.TimedOut = timedOut
		res.Inconclusive = inconclusive
		if inconclusive {
			res.Error = fmt.Sprintf("binary at %s could not be executed here (OS refused exec: permission/capability, e.g. cap_net_raw in a restricted container) — inconclusive, not proven broken; manifest entry kept", path)
		} else if timedOut {
			res.Error = fmt.Sprintf("binary at %s timed out on --version/--help (%ds, then %ds retry) — may be slow under load, not proven broken; manifest entry kept", path, int(verifyTimeout/time.Second), int(verifyRetryTimeout/time.Second))
		} else {
			res.Error = fmt.Sprintf("binary at %s produced no --version/--help output (exit code not 0/1/255, or 2 without a usage screen, with output) — reinstall with: shikari tools install %s", path, name)
		}
		return res
	}
	// Lane FLOW-ARGV: a binary that answers --help can still be
	// unable to run its seeded argv (old gitleaks without the
	// git/dir/stdin verbs; webanalyze without technologies.json).
	// Capability-probe those two so "installed" never counts a
	// binary every flow would die on; Install then falls through
	// to the real (pinned/provisioning) install route.
	if why := capabilityError(name, path); why != "" {
		res.Error = why
		return res
	}
	res.OK, res.Version = true, ver
	return res
}

// VerifyAll verifies every catalog tool, in catalog order.
func VerifyAll() ([]VerifyResult, error) {
	cat, err := DefaultCatalog()
	if err != nil {
		return nil, err
	}
	out := make([]VerifyResult, 0, len(cat.Tools))
	for i := range cat.Tools {
		out = append(out, VerifyTool(cat.Tools[i].Name))
	}
	return out, nil
}

// runStdinProbe runs a stdin-filter binary with empty stdin and
// reports whether it exits 0 promptly.
func runStdinProbe(path string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), verifyTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path)
	cmd.WaitDelay = probeWaitDelay
	cmd.Stdin = strings.NewReader("")
	out, err := procguard.CombinedOutput(cmd)
	_ = out
	return err == nil && ctx.Err() == nil
}
