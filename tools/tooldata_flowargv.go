package tools

// Lane FLOW-ARGV (24-25 Dec 2026): the five argv bugs the lab
// flow run exposed were not all template typos. Two were
// capability/dependency gaps a plain --help probe cannot see:
//
//   - gitleaks: argv uses the pinned v8.30.1 verbs git/dir/stdin,
//     but a working OLD system binary (Ubuntu 8.16.0, verbs
//     detect/protect only) verified OK and was counted installed,
//     so the pinned release was never installed and every flow
//     died "unknown command dir". Verify now capability-probes
//     the verbs; a verb-less binary is not ready and Install
//     falls through to the pinned github-release install.
//   - webanalyze: the binary runs but FTLs without its
//     technologies.json definitions, which no install route
//     provisioned and no runner passed via -apps. Install now
//     provisions the file beside the binary (the binary's own
//     -update), Verify names the missing dep, and runners pass
//     -apps <WebanalyzeAppsFile()>.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"shikari/core/procguard"
)

// WebanalyzeAppsFile resolves the webanalyze technologies.json
// definitions file: beside the resolved webanalyze binary first
// (where install provisions it), then the bundled dir, cwd, and
// home (manual `webanalyze -update` spots). "" = dep missing;
// callers must BLOCKED-name it, never run and claim 0 tech.
func WebanalyzeAppsFile() string {
	var candidates []string
	if p, _, ok := Resolve("webanalyze"); ok {
		candidates = append(candidates, filepath.Join(filepath.Dir(p), "technologies.json"))
	}
	candidates = append(candidates, filepath.Join(BundledDir(), "technologies.json"), "technologies.json")
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, "technologies.json"))
	}
	seen := map[string]bool{}
	for _, c := range candidates {
		if seen[c] {
			continue
		}
		seen[c] = true
		if st, err := os.Stat(c); err == nil && !st.IsDir() && st.Size() > 0 {
			return c
		}
	}
	return ""
}

// gitleaksVerbsOK reports whether gitleaks --help lists the
// pinned >=8.19 verbs git/dir/stdin as commands. The old
// detect/protect-only help (<=8.18, e.g. Ubuntu 8.16.0) fails:
// every seeded gitleaks argv would die "unknown command".
func gitleaksVerbsOK(help string) bool {
	found := map[string]bool{}
	for _, line := range strings.Split(help, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "git", "dir", "stdin":
			found[fields[0]] = true
		}
	}
	return found["git"] && found["dir"] && found["stdin"]
}

// runHelpText runs binary --help and returns its full output
// (bounded by the verify timeout). Capability probes need the
// whole screen, not firstLine.
func runHelpText(path string) string {
	return runProbeText(path, "--help")
}

func runProbeText(path string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), verifyTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = probeWaitDelay
	out, _ := procguard.CombinedOutput(cmd)
	return string(out)
}

// CapabilityError is the exported form of capabilityError for
// runners/tests outside package tools: a resolved binary that
// cannot run its seeded argv must be named, never run blind.
// NEXT12: capability probes exec the binary (-Help/--help);
// cache per binary identity (path+size+mtime) so a hunt does
// not re-probe before every run. webanalyze is excluded: its
// verdict is a data file that can appear beside an unchanged
// binary.
var capabilityCache sync.Map // string -> string

func CapabilityError(name, path string) string {
	if strings.EqualFold(name, "webanalyze") {
		return capabilityError(name, path)
	}
	key := strings.ToLower(name) + "|" + path
	if st, err := os.Stat(path); err == nil {
		key += fmt.Sprintf("|%d|%d", st.Size(), st.ModTime().UnixNano())
	}
	if v, ok := capabilityCache.Load(key); ok {
		return v.(string)
	}
	why := capabilityError(name, path)
	capabilityCache.Store(key, why)
	return why
}

// capabilityError returns a named not-ready reason when a binary
// that passed the generic --version/--help probe still cannot
// run its seeded argv (wrong verb set, missing data dep).
// "" = capable.
func capabilityError(name, path string) string {
	switch strings.ToLower(name) {
	case "gitleaks":
		if !gitleaksVerbsOK(runHelpText(path)) {
			return fmt.Sprintf("binary at %s is an old gitleaks without the git/dir/stdin verbs (pinned v8.30.1 argv cannot run on it) — reinstall the pinned release with: shikari tools install gitleaks", path)
		}
	case "john":
		// Lane suitefix-C: stock john 1.9.0 (Ubuntu apt "john")
		// has no --pot/--max-run-time and no Raw-* formats;
		// the seeded argv is john-jumbo (Kali) only. A stock
		// binary verified OK and every crack died "Unknown
		// option" with the tail redacted to 0 bytes.
		if !strings.Contains(strings.ToLower(runProbeText(path, "--list=formats")), "raw-md5") {
			return fmt.Sprintf("binary at %s is stock john without the john-jumbo options/formats (--pot, --max-run-time, Raw-MD5) the crack argv needs — install john-jumbo (Kali john)", path)
		}
	case "nikto":
		// Lane suitefix-C: nikto 2.1.5 (Ubuntu) has no json
		// output format; seeded argv is -Format json (2.5+).
		// It died "Invalid output format" and the runner
		// reported only "no -Format json output".
		if !strings.Contains(strings.ToLower(runProbeText(path, "-Help")), "json") {
			return fmt.Sprintf("binary at %s is an old nikto without the json output format (-Format json needs nikto 2.5+) — install a current nikto", path)
		}
	case "webanalyze":
		if WebanalyzeAppsFile() == "" {
			return fmt.Sprintf("binary at %s runs but its technologies.json definitions are missing (BLOCKED:dep-missing, never 0 tech) — reinstall to provision them beside the binary: shikari tools install webanalyze", path)
		}
	}
	return ""
}

// provisionToolData provisions the data file a tool needs beside
// its binary after a successful install, whichever route
// installed it (prebuilt, go-install, github-release). A tool
// without a data dep is a no-op. Failure is an install failure:
// a binary that cannot run its argv is not installed.
func provisionToolData(ctx context.Context, entry *Tool, destBinary string) error {
	if err := provisionTakeoverData(ctx, entry); err != nil {
		return err
	}
	if entry.Name == "jsleak" {
		return provisionJsleakLibpcre(entry, destBinary)
	}
	if entry.Name != "webanalyze" {
		return nil
	}
	dir := BundledDir()
	if destBinary != "" {
		dir = filepath.Dir(destBinary)
	}
	dest := filepath.Join(dir, "technologies.json")
	if validTechnologiesFile(dest) {
		return nil
	}
	bin := destBinary
	if bin == "" {
		bin = filepath.Join(dir, entry.Binary)
	}
	// The binary's own -update fetches the current definitions
	// into its cwd; run it in the bundled dir so the file lands
	// beside the binary, where WebanalyzeAppsFile looks first.
	uctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(uctx, bin, "-update")
	cmd.Dir = dir
	cmd.WaitDelay = probeWaitDelay
	out, err := procguard.CombinedOutput(cmd)
	if err != nil {
		return fmt.Errorf("install %s: binary installed but technologies.json provisioning (webanalyze -update) failed: %w (%s) — rerun `shikari tools install webanalyze` to repair", entry.Name, err, tailString(string(out), 512))
	}
	if !validTechnologiesFile(dest) {
		return fmt.Errorf("install %s: webanalyze -update ran but %s is missing or not a valid technologies definitions file — rerun `shikari tools install webanalyze` to repair", entry.Name, dest)
	}
	return nil
}

// validTechnologiesFile: a non-empty JSON object with a
// non-empty "technologies" map (the shape webanalyze -update
// writes and -apps reads).
func validTechnologiesFile(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return false
	}
	var doc struct {
		Technologies map[string]json.RawMessage `json:"technologies"`
	}
	return json.Unmarshal(data, &doc) == nil && len(doc.Technologies) > 0
}

// jsleakNeedsLibpcre reports whether probe output is the loader
// failure of the pinned upstream jsleak binary: it is dynamically
// linked against libpcre.so.3 (PCRE1), which modern distros no
// longer ship (only libpcre2), so on a fresh machine it dies
// exit 127 before main (25 Dec 2026 freshverify). The binary is
// fine; its shared library is missing.
func jsleakNeedsLibpcre(helpText string) bool {
	return strings.Contains(helpText, "libpcre.so.3") &&
		strings.Contains(strings.ToLower(helpText), "error while loading shared libraries")
}

// wrapJsleakWithLibDir renames the real binary to <dest>.real and
// writes a launcher at dest that execs it with libDir prepended
// to LD_LIBRARY_PATH. Idempotent: an existing launcher (marker
// line) with its .real beside it is left untouched.
func wrapJsleakWithLibDir(dest, libDir string) error {
	real := dest + ".real"
	if data, err := os.ReadFile(dest); err == nil &&
		strings.Contains(string(data), "shikari jsleak launcher") {
		if _, err := os.Stat(real); err == nil {
			return nil
		}
	}
	if err := os.Rename(dest, real); err != nil {
		return fmt.Errorf("jsleak launcher: cannot move binary aside: %w", err)
	}
	script := "#!/bin/sh\n" +
		"# shikari jsleak launcher: upstream binary needs libpcre.so.3\n" +
		"# (PCRE1), provisioned per-user into the apt prefix.\n" +
		"LD_LIBRARY_PATH=\"" + libDir + "${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}\" exec \"" + real + "\" \"$@\"\n"
	if err := os.WriteFile(dest, []byte(script), 0o755); err != nil {
		_ = os.Rename(real, dest)
		return fmt.Errorf("jsleak launcher: cannot write launcher: %w", err)
	}
	return nil
}

// provisionJsleakLibpcre makes the pinned jsleak binary runnable
// on Linux when libpcre.so.3 is absent system-wide: download the
// libpcre3 package closure through the same home-apt route the
// apt tools use (no sudo, .deb cache + extracted prefix), then
// wrap the binary with LD_LIBRARY_PATH pointing at the extracted
// lib dir. A binary that already runs (system libpcre3 present)
// is left exactly as installed. Failure is a named install
// failure, never a silently broken binary counted installed.
func provisionJsleakLibpcre(entry *Tool, destBinary string) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	dest := destBinary
	if dest == "" {
		dest = filepath.Join(BundledDir(), entry.Binary)
	}
	if !jsleakNeedsLibpcre(runHelpText(dest)) {
		return nil
	}
	cacheDir := AptCacheDir()
	fetched, err := downloadAptClosure("libpcre3", cacheDir)
	if err != nil {
		return fmt.Errorf("install jsleak: binary needs libpcre.so.3 (PCRE1, not shipped by modern distros) and provisioning the libpcre3 package failed: %w — install libpcre3 with your package manager, then rerun `shikari tools install jsleak`", err)
	}
	root := AptRootDir()
	for _, f := range fetched {
		if err := extractDeb(filepath.Join(cacheDir, f), root); err != nil {
			return fmt.Errorf("install jsleak: extracting libpcre3 closure %s failed: %w", f, err)
		}
	}
	libDir := ""
	for _, rel := range []string{"lib/x86_64-linux-gnu", "usr/lib/x86_64-linux-gnu", "lib/aarch64-linux-gnu", "usr/lib/aarch64-linux-gnu", "lib", "usr/lib"} {
		if _, err := os.Stat(filepath.Join(root, rel, "libpcre.so.3")); err == nil {
			libDir = filepath.Join(root, rel)
			break
		}
	}
	if libDir == "" {
		return fmt.Errorf("install jsleak: libpcre3 closure extracted to %s but libpcre.so.3 not found under it — install libpcre3 with your package manager, then rerun `shikari tools install jsleak`", root)
	}
	return wrapJsleakWithLibDir(dest, libDir)
}
