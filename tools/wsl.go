// Package tools — WSL execution for linux-only tools (plan/88).
//
// A linux-only catalog tool cannot run natively on Windows, but it
// CAN run when the machine has Linux, or WSL with a distro. The
// dynamic rule the user ordered:
//
//	Linux (GOOS=linux)            -> run directly (native).
//	Windows + WSL with a distro   -> run inside WSL (wsl -d <distro>).
//	Windows + no WSL              -> the tool itself warns:
//	                                 "install WSL or Linux".
//
// WSLAvailable caches the distro lookup (one wsl.exe call per
// process) so `tools list` does not spawn wsl.exe 137 times.
// WSLPresentBatch checks many binaries in ONE wsl invocation so
// the list stays fast (one WSL startup, not one per tool).
package tools

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Probe timeouts (wave2-T): a wedged wsl.exe must not hang
// `tools status` forever. Detection is a local query; 30s is
// generous even for a cold WSL service start, and the batch check
// gets 60s because it also starts the distro.
var (
	wslProbeTimeout = 30 * time.Second
	wslBatchTimeout = 60 * time.Second
)

// execProbe runs a short detection command with a hard timeout and
// returns its stdout.
//
// WaitDelay is load-bearing, not decoration (18 Dec 2026 external
// suite hang, TestRunExploitDBMissing >20m): a wedged WSL guest
// makes `wsl.exe -d kali-linux -- command -v searchsploit` block
// past the context timeout; CommandContext kills wsl.exe but
// Output() still waits for stdout-pipe EOF, and the WSL relay
// holds that pipe open indefinitely, so the "30s probe" never
// returned. Same pipe-holding-grandchild shape runwait.go bounds
// for tool runners and verify.go bounds for verify probes;
// execProbe was the one probe path missing it.
func execProbe(timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = probeWaitDelay
	return cmd.Output()
}

// wslCmdWaitDelay bounds the pipe wait of every WSL tool command
// after exit/context-cancel, set at construction so a caller that
// forgets its own bound (modules/external boundToolCmd,
// core/orchestrate) still cannot hang on a guest-held pipe.
// Callers may override cmd.WaitDelay after construction.
var wslCmdWaitDelay = 5 * time.Second

// Guest-down circuit breaker: when a guest-exec probe times out
// (wedged distro, 18 Dec 2026), every later binary probe would
// otherwise pay the full probe timeout again - a suite or hunt
// touching N linux tools stalls N x timeout. Within the TTL,
// presence probes fail fast as not-present/blocked; after it the
// next probe retries for real, so a recovered guest is picked up
// without a process restart. Timeout results are NOT cached as
// "binary missing": absence was never proven.
var wslGuestDownTTL = 2 * time.Minute

var wslGuestDown struct {
	mu    sync.Mutex
	until time.Time
}

func wslGuestIsDown() bool {
	wslGuestDown.mu.Lock()
	defer wslGuestDown.mu.Unlock()
	return time.Now().Before(wslGuestDown.until)
}

func markWSLGuestDown() {
	wslGuestDown.mu.Lock()
	defer wslGuestDown.mu.Unlock()
	wslGuestDown.until = time.Now().Add(wslGuestDownTTL)
}

func clearWSLGuestDown() {
	wslGuestDown.mu.Lock()
	defer wslGuestDown.mu.Unlock()
	wslGuestDown.until = time.Time{}
}

// wslCache holds the WSL detection result. A positive result is
// cached for the process; a negative result only for
// wslGuestDownTTL - a wedged WSL service at first probe (18 Dec
// 2026: even `--list --quiet` timed out) must not disable every
// linux-only tool for the whole run once WSL recovers. The old
// sync.Once cached the negative forever.
var wslCache struct {
	mu       sync.Mutex
	distro   string
	present  bool
	negUntil time.Time
}

// WSLExePath returns the wsl.exe to invoke: %SystemRoot%\System32\
// wsl.exe when it exists, else the bare name for PATH lookup. An
// absolute path is immune to PATH manipulation — a test that strips
// PATH for tool isolation (neutraliseToolsEnv) must not break WSL
// detection. Proven 2026-11-27: exec.Command("wsl.exe") failed
// LookPath under a stripped PATH and sync.Once cached the failure
// for the whole test process, so 12 tests reported "install WSL"
// on a machine that has kali-linux.
func WSLExePath() string {
	if runtime.GOOS != "windows" {
		return "wsl.exe"
	}
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	p := filepath.Join(root, "System32", "wsl.exe")
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return p
	}
	return "wsl.exe"
}

// WSLAvailable reports whether WSL with a distro is usable on this
// machine, and the default distro name (e.g. "kali-linux").
// On non-Windows it is always ("", false): native Linux runs the
// tools directly and macOS has no WSL.
func WSLAvailable() (string, bool) {
	if runtime.GOOS != "windows" {
		return "", false
	}
	// laneN6: hermetic tests / operator opt-out. Without this,
	// fake-binary and missing-tool tests leaked into the real
	// WSL distro once its tool pack was installed (cloud-enum,
	// traceroute, theHarvester fakes never ran).
	if os.Getenv("SHIKARI_DISABLE_WSL") == "1" {
		return "", false
	}
	wslCache.mu.Lock()
	defer wslCache.mu.Unlock()
	if wslCache.present {
		return wslCache.distro, true
	}
	if time.Now().Before(wslCache.negUntil) {
		return "", false
	}
	start := time.Now()
	out, err := execProbe(wslProbeTimeout, WSLExePath(), "--list", "--quiet")
	if err != nil && time.Since(start) >= wslProbeTimeout {
		// Timed out: WSL service wedged. No retry - it would
		// pay the full timeout again (60s observed 18 Dec
		// 2026 in TestRunExploitDBMissing). Breaker + negative
		// TTL, then a later call re-probes for real.
		markWSLGuestDown()
		wslCache.negUntil = time.Now().Add(wslGuestDownTTL)
		return "", false
	}
	if err != nil {
		// Fast error only: one retry before caching the
		// negative, cold-start flake precedent.
		start = time.Now()
		out, err = execProbe(wslProbeTimeout, WSLExePath(), "--list", "--quiet")
		if err != nil && time.Since(start) >= wslProbeTimeout {
			markWSLGuestDown()
			wslCache.negUntil = time.Now().Add(wslGuestDownTTL)
			return "", false
		}
	}
	if err != nil {
		wslCache.negUntil = time.Now().Add(wslGuestDownTTL)
		return "", false
	}
	// --list --quiet prints one distro per line; the first
	// non-empty line is the default distro. Output may be
	// UTF-16LE on some Windows builds; strip NULs.
	text := strings.ReplaceAll(string(out), "\x00", "")
	for _, line := range strings.Split(text, "\n") {
		d := strings.TrimSpace(strings.TrimPrefix(line, "*"))
		if d != "" {
			wslCache.distro = d
			wslCache.present = true
			clearWSLGuestDown()
			return d, true
		}
	}
	wslCache.negUntil = time.Now().Add(wslGuestDownTTL)
	return "", false
}

// WSLAvailableRetry is WSLAvailable with bounded retries for
// install paths: under heavy load `wsl --list --quiet` can
// time out once and the negative cache then refuses a distro
// that exists (lane F lab, 19 Dec 2026: openssl install
// claimed "install WSL" on a machine with kali-linux). Each
// retry clears the negative cache and re-probes for real.
func WSLAvailableRetry() (string, bool) {
	for attempt := 0; attempt < 3; attempt++ {
		if distro, ok := WSLAvailable(); ok {
			return distro, true
		}
		wslCache.mu.Lock()
		wslCache.negUntil = time.Time{}
		wslCache.mu.Unlock()
		clearWSLGuestDown()
		if attempt < 2 {
			time.Sleep(3 * time.Second)
		}
	}
	return "", false
}

// WSLWarning is the message shown when a linux-only tool cannot run
// because neither Linux nor WSL is available.
func WSLWarning() string {
	return "install WSL or Linux to run linux-only tools (run: wsl --install, then install a distro)"
}

// WinPathToWSL converts a Windows path to its WSL mount path:
// D:\tools\foo -> /mnt/d/tools/foo, D:/tools/foo -> /mnt/d/tools/foo.
// A value that is not a drive-letter path is returned unchanged.
func WinPathToWSL(p string) string {
	if len(p) < 3 {
		return p
	}
	drive := p[0]
	if (drive < 'A' || drive > 'Z') && (drive < 'a' || drive > 'z') {
		return p
	}
	if p[1] != ':' || (p[2] != '\\' && p[2] != '/') {
		return p
	}
	rest := strings.ReplaceAll(p[3:], "\\", "/")
	return "/mnt/" + strings.ToLower(string(drive)) + "/" + rest
}

// wslTranslateArg converts one tool argument for WSL: a Windows
// path becomes a /mnt/<drive>/ path; anything else passes through.
func wslTranslateArg(a string) string {
	return WinPathToWSL(a)
}

// WSLCommand builds the command that runs a linux-only tool inside
// WSL: wsl -d <distro> <binary> <args...>. Windows paths in the
// arguments are translated to /mnt/<drive>/ paths so files the
// caller passes (template dirs, target lists) resolve inside WSL.
func WSLCommand(distro, binary string, args ...string) *exec.Cmd {
	return WSLCommandContext(context.Background(), distro, binary, args...)
}

// WSLCommandContext is WSLCommand with a context (for timeouts).
func WSLCommandContext(ctx context.Context, distro, binary string, args ...string) *exec.Cmd {
	argv := []string{"-d", distro, binary}
	for _, a := range args {
		argv = append(argv, wslTranslateArg(a))
	}
	cmd := exec.CommandContext(ctx, WSLExePath(), argv...)
	cmd.WaitDelay = wslCmdWaitDelay
	return cmd
}

// WSLCommandContextEnv is WSLCommandContext with child-process
// env assignments ("VAR=value"): wsl -d <distro> env VAR=value
// ... <binary> <args...>. Plain env inheritance does not cross
// into the WSL guest, so a credential the caller resolved (a
// stored key, an env var, a tool-config value) must travel as
// explicit `env` assignments — that is how a stored WPScan
// token reaches wpscan inside WSL (cred-lane Batch 3).
// Assignments are single argv elements, so a value containing
// spaces stays one assignment. When env is empty it is exactly
// WSLCommandContext.
func WSLCommandContextEnv(ctx context.Context, distro, binary string, env []string, args ...string) *exec.Cmd {
	if len(env) == 0 {
		return WSLCommandContext(ctx, distro, binary, args...)
	}
	argv := []string{"-d", distro, "env"}
	argv = append(argv, env...)
	argv = append(argv, binary)
	for _, a := range args {
		argv = append(argv, wslTranslateArg(a))
	}
	cmd := exec.CommandContext(ctx, WSLExePath(), argv...)
	cmd.WaitDelay = wslCmdWaitDelay
	return cmd
}

// LookupTool finds a catalog entry by tool name first, then by
// binary name. It returns nil when the catalog cannot be loaded
// or neither matches — a bad catalog must never break a scan that
// only needs to find a binary.
func LookupTool(name string) *Tool {
	c, err := DefaultCatalog()
	if err != nil {
		return nil
	}
	return c.Lookup(name)
}

// WSLToolPresent reports whether a binary exists in the WSL distro
// (one wsl invocation). Use WSLPresentBatch when checking many.
// Bool-only wrapper over WSLToolPresentE for callers that cannot
// surface a reason; resolvers that print a named skip MUST use
// WSLToolPresentE so an inconclusive probe is never reported as
// "not installed" (23 Dec 2026 user hunt: msfconsole, openssl,
// whatweb, nikto and 7 more linux tools were all reported missing
// from kali-linux while every one was installed at /usr/bin - the
// probe had failed, the binaries had not).
func WSLToolPresent(distro, binary string) bool {
	_, present, _ := WSLToolPresentE(distro, binary)
	return present
}

// wslPresentEntry is one memoised probe answer. A proven-present
// answer is cached for the process (binaries do not vanish
// mid-hunt); a proven-missing answer only for wslNegativeTTL, so
// a tool installed mid-run (or a guest that was still booting
// when it answered) is picked up without a process restart. The
// old cache stored a fast-error negative FOREVER, which is how
// one bad probe at hunt start disabled a tool for the whole run.
type wslPresentEntry struct {
	path    string
	present bool
	until   time.Time // zero = no expiry (proven present)
}

var wslPresentCache sync.Map // string -> wslPresentEntry

// wslNegativeTTL bounds a proven-missing cache entry.
var wslNegativeTTL = 2 * time.Minute

// wslProbeExec is the probe seam (execProbe in production) so
// tests can prove the inconclusive/missing split without wsl.exe.
var wslProbeExec = execProbe

// wslProbeScript builds the guest-side presence check. The
// trailing marker is the proof the guest shell actually ran:
// without it, a wsl.exe failure (service down, distro stopped
// mid-boot, relay error) is indistinguishable from a missing
// binary, and the old `command -v` exit-code probe reported
// both as "not installed". Well-known dirs are checked too, so
// a guest PATH that lacks /usr/bin (non-login shell) still
// resolves an installed binary, and the printed path is what
// the runner later executes. No $variable (outer-shell
// expansion, see WSLPresentBatch).
func wslProbeScript(binary string) string {
	return "command -v " + binary +
		"; test -x /usr/bin/" + binary + " && echo /usr/bin/" + binary +
		"; test -x /usr/local/bin/" + binary + " && echo /usr/local/bin/" + binary +
		"; echo SHIKARI_PROBE_DONE; true"
}

// wslProbeParse reads wslProbeScript output: (guestPath, proven).
// proven=false means the marker never printed - the guest did
// not answer, so presence was neither proven nor disproven. A
// /mnt/ path is Windows PATH interop, not a guest install.
func wslProbeParse(out []byte) (string, bool) {
	proven := false
	found := ""
	for _, line := range strings.Split(strings.ReplaceAll(string(out), "\x00", ""), "\n") {
		line = strings.TrimSpace(line)
		if line == "SHIKARI_PROBE_DONE" {
			proven = true
			continue
		}
		if found == "" && strings.HasPrefix(line, "/") && !strings.HasPrefix(line, "/mnt/") {
			found = line
		}
	}
	if !proven {
		return "", false
	}
	return found, true
}

// wslBinaryNameOK guards the sh -c script: catalog binary names
// only (letters, digits, dot, dash, underscore, plus).
func wslBinaryNameOK(binary string) bool {
	if binary == "" {
		return false
	}
	for _, r := range binary {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '.' || r == '-' || r == '_' || r == '+') {
			return false
		}
	}
	return true
}

// WSLToolPresentE probes one binary in the distro and splits the
// three answers the bool probe used to merge:
//
//   - present: (guestPath, true, nil) - guestPath is the path
//     the runner should execute (PATH-independent).
//   - proven missing: ("", false, nil) - the guest shell ran
//     (marker printed) and found nothing.
//   - inconclusive: ("", false, err) - timeout, guest-down
//     breaker, or wsl.exe failure. Presence was NOT disproven;
//     callers must name it as unverified, never "not installed".
//     Inconclusive answers are never cached.
func WSLToolPresentE(distro, binary string) (string, bool, error) {
	if !wslBinaryNameOK(binary) {
		return "", false, fmt.Errorf("wsl probe: unsafe binary name %q", binary)
	}
	key := distro + "\x00" + binary
	if v, ok := wslPresentCache.Load(key); ok {
		e := v.(wslPresentEntry)
		if e.until.IsZero() || time.Now().Before(e.until) {
			return e.path, e.present, nil
		}
		wslPresentCache.Delete(key)
	}
	if wslGuestIsDown() {
		// Fail fast, do not cache: the guest, not the binary,
		// is the problem, and presence was never disproven.
		return "", false, fmt.Errorf("wsl guest %q unreachable: a presence probe timed out recently (wedged or still-booting distro?) - presence of %s NOT disproven, retrying after %s", distro, binary, wslGuestDownTTL)
	}
	probe := func() (string, error) {
		start := time.Now()
		out, err := wslProbeExec(wslProbeTimeout, WSLExePath(), "-d", distro, "--", "sh", "-c", wslProbeScript(binary))
		if err != nil && time.Since(start) >= wslProbeTimeout {
			markWSLGuestDown()
			return "", fmt.Errorf("wsl probe for %s in distro %q timed out after %s (guest wedged or cold-starting) - presence NOT disproven", binary, distro, wslProbeTimeout)
		}
		if path, proven := wslProbeParse(out); proven {
			return path, nil
		}
		if err != nil {
			return "", fmt.Errorf("wsl probe for %s in distro %q failed (%v) with no guest answer - presence NOT disproven", binary, distro, err)
		}
		return "", fmt.Errorf("wsl probe for %s in distro %q returned no guest marker - presence NOT disproven", binary, distro)
	}
	path, err := probe()
	if err != nil && !wslGuestIsDown() {
		// Fast error only: one retry before declaring the
		// probe inconclusive (cold-start flake precedent). A
		// timeout already armed the breaker and is not retried.
		path, err = probe()
	}
	if err != nil {
		return "", false, err
	}
	clearWSLGuestDown()
	if path != "" {
		wslPresentCache.Store(key, wslPresentEntry{path: path, present: true})
		return path, true, nil
	}
	wslPresentCache.Store(key, wslPresentEntry{present: false, until: time.Now().Add(wslNegativeTTL)})
	return "", false, nil
}

// WSLPresentBatch checks many binaries in ONE wsl invocation and
// returns the set that exists in the distro.
//
// The check is one `command -v <binary>` per binary, joined with
// `;`, ending with `; true` so the shell always exits 0 even when
// the last binary is absent (Output() discards stdout on a
// non-zero exit, which would report every tool missing).
//
// Deliberately NO shell loop and NO `$variable`: wsl.exe hands the
// command line to the distro through an outer shell pass, which
// expands `$variables` before the inner `sh -c` script runs - a
// `$t` assigned inside the script expands to empty, so the old
// `for t in ...; do if command -v "$t"` loop found NOTHING
// (every linux-only tool reported "not installed", including nmap
// and msfconsole which were installed). Each `command -v` prints
// the full path when the binary exists; the binary name is the
// basename of the printed path.
func WSLPresentBatch(distro string, binaries []string) map[string]bool {
	found, _ := WSLPresentBatchE(distro, binaries)
	return found
}

// WSLPresentBatchE is WSLPresentBatch with the probe error
// surfaced (ship0132): a wedged WSL distro (boot hangs past
// both 60s windows, live-proven 17 Dec 2026) must read as
// BLOCKED/timeout, never as "every binary missing" — the old
// empty-map-on-error made the live test FAIL and tools list
// claim linux tools absent when WSL itself never answered.
func WSLPresentBatchE(distro string, binaries []string) (map[string]bool, error) {
	found := map[string]bool{}
	if len(binaries) == 0 {
		return found, nil
	}
	if wslGuestIsDown() {
		return found, fmt.Errorf("wsl guest unreachable: a presence probe timed out recently (wedged distro?), retrying after %s", wslGuestDownTTL)
	}
	start := time.Now()
	out, err := execProbe(wslBatchTimeout, WSLExePath(), "-d", distro, "--", "sh", "-c", wslPresentBatchScript(binaries))
	if err != nil && time.Since(start) >= wslBatchTimeout {
		markWSLGuestDown()
		return found, err
	}
	if err != nil {
		// One retry on a fast error only, same reason as
		// WSLToolPresent; a timed-out batch is not retried -
		// it would pay the full batch timeout again.
		start = time.Now()
		out, err = execProbe(wslBatchTimeout, WSLExePath(), "-d", distro, "--", "sh", "-c", wslPresentBatchScript(binaries))
		if err != nil && time.Since(start) >= wslBatchTimeout {
			markWSLGuestDown()
		}
	}
	if err != nil {
		return found, err
	}
	clearWSLGuestDown()
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "/mnt/") {
			continue // Windows PATH interop, not a guest install (lane F)
		}
		found[path.Base(line)] = true
	}
	return found, nil
}

// wslPresentBatchScript builds the one-shot presence script: one
// `command -v` per binary, `;`-joined, ending with `; true`.
// No loop, no `$variable` (see WSLPresentBatch).
func wslPresentBatchScript(binaries []string) string {
	var sb strings.Builder
	for _, b := range binaries {
		sb.WriteString("command -v ")
		sb.WriteString(b)
		sb.WriteString("; ")
	}
	sb.WriteString("true")
	return sb.String()
}

// WSLInstallHint returns the command that installs a catalog tool
// inside the WSL distro, by its install method. Empty only when
// the method has no scriptable WSL install path.
func WSLInstallHint(distro string, t *Tool) string {
	if t == nil {
		return ""
	}
	switch t.Method {
	case "apt":
		pkg := t.Binary
		if t.Package != "" {
			pkg = t.Package
		}
		return fmt.Sprintf("wsl -d %s sudo apt update && wsl -d %s sudo apt install -y %s", distro, distro, pkg)
	case "pip":
		return fmt.Sprintf("wsl -d %s pip install %s", distro, t.Binary)
	case "go":
		// The bare binary name is NOT a module path: `go install
		// subfinder@latest` fails. The catalog Package holds the
		// real module path (already suffixed @latest).
		pkg := t.Package
		if pkg == "" {
			pkg = t.Binary + "@latest"
		}
		return fmt.Sprintf("wsl -d %s go install %s", distro, pkg)
	case "github-release":
		// No package manager owns these: point at the release
		// page so the line is actionable instead of bare.
		if t.Source != "" {
			return fmt.Sprintf("download a Linux release from %s and place %s in the WSL PATH", t.Source, t.Binary)
		}
		return fmt.Sprintf("download a Linux release for %s and place %s in the WSL PATH", t.Name, t.Binary)
	}
	return ""
}

// WSLStatusLine is the one-line status `tools list` prints for a
// linux-only tool. When WSL is available it names the distro and
// whether the tool is present there; when WSL is absent it is the
// install warning. present is consulted only when WSL is up.
func WSLStatusLine(distro string, present bool, t *Tool) string {
	if present {
		return fmt.Sprintf("wsl (%s) — installed", distro)
	}
	hint := WSLInstallHint(distro, t)
	if hint != "" {
		return fmt.Sprintf("wsl (%s) — not installed (%s)", distro, hint)
	}
	return fmt.Sprintf("wsl (%s) — not installed", distro)
}
